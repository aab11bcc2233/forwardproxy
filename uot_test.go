package forwardproxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestUoTVersion(t *testing.T) {
	if uotVersion("sp.v2.udp-over-tcp.arpa") != 2 {
		t.Fatal("v2 magic not recognized")
	}
	if uotVersion("SP.UDP-OVER-TCP.ARPA") != 1 {
		t.Fatal("legacy magic not recognized")
	}
	if uotVersion("example.com") != 0 {
		t.Fatal("ordinary host recognized as UoT")
	}
}

func TestUoTAddressRoundTrip(t *testing.T) {
	for _, addr := range []uotAddress{
		{host: "8.8.8.8", port: 53},
		{host: "2001:db8::1", port: 443},
		{host: "example.com", port: 5353},
	} {
		encoded := appendUoTAddress(nil, addr)
		decoded, err := readUoTAddress(bytes.NewReader(encoded))
		if err != nil {
			t.Fatalf("%v: %v", addr, err)
		}
		if decoded != addr {
			t.Fatalf("round trip: got %v want %v", decoded, addr)
		}
	}
	// Frame address type codes are UoT's own: 0=v4, 1=v6, 2=domain.
	if got := appendUoTAddress(nil, uotAddress{host: "example.com", port: 53})[0]; got != 2 {
		t.Fatalf("domain type code = %d, want 2", got)
	}
}

func TestSOCKSAddressRoundTrip(t *testing.T) {
	for _, addr := range []uotAddress{
		{host: "8.8.8.8", port: 53},
		{host: "2001:db8::1", port: 443},
		{host: "example.com", port: 5353},
	} {
		encoded := appendSOCKSAddress(nil, addr)
		decoded, err := readSOCKSAddress(bytes.NewReader(encoded))
		if err != nil {
			t.Fatalf("%v: %v", addr, err)
		}
		if decoded != addr {
			t.Fatalf("round trip: got %v want %v", decoded, addr)
		}
	}
}

// fakeSocksServer implements just enough SOCKS5 for UDP ASSOCIATE and
// relays datagrams to a UDP echo target, rewriting nothing.
func fakeSocksServer(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	udpRelay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greeting [3]byte
				if _, err := io.ReadFull(conn, greeting[:]); err != nil {
					return
				}
				// Skip any extra methods.
				if greeting[1] > 1 {
					extra := make([]byte, int(greeting[1])-1)
					if _, err := io.ReadFull(conn, extra); err != nil {
						return
					}
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				var req [10]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				if req[1] != 3 { // UDP ASSOCIATE
					return
				}
				relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
				if _, err := conn.Write(reply); err != nil {
					return
				}
				// Hold the control connection open.
				_, _ = io.Copy(io.Discard, conn)
			}(conn)
		}
	}()
	// Relay loop: strip SOCKS UDP header, echo payload back with the
	// original destination as source.
	go func() {
		buf := make([]byte, 65535)
		for {
			n, clientAddr, err := udpRelay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dst, payload, err := parseSOCKSUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			reply := []byte{0, 0, 0}
			reply = appendSOCKSAddress(reply, dst)
			reply = append(reply, payload...)
			_, _ = udpRelay.WriteToUDP(reply, clientAddr)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		_ = udpRelay.Close()
	}
}

func TestSocksPacketConnEcho(t *testing.T) {
	// Some sandboxes block unconnected UDP sendto, which the fake
	// relay needs to reply; connected UDP (the production path) works.
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	_, probeErr := probe.WriteToUDP([]byte{0}, probe.LocalAddr().(*net.UDPAddr))
	_ = probe.Close()
	if probeErr != nil {
		t.Skipf("unconnected UDP sendto unavailable: %v", probeErr)
	}
	addr, cleanup := fakeSocksServer(t)
	defer cleanup()
	h := &Handler{upstream: &url.URL{Scheme: "socks5", Host: addr}, DialTimeout: 5000000000}
	pkt, err := h.dialSocksPacketConn()
	if err != nil {
		t.Fatal(err)
	}
	defer pkt.Close()
	dst := uotAddress{host: "8.8.8.8", port: 53}
	if err := pkt.Send(dst, []byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	_ = pkt.udp.SetReadDeadline(time.Now().Add(2 * time.Second))
	src, payload, err := pkt.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if src != dst || string(payload) != "dns-query" {
		t.Fatalf("got %v %q", src, payload)
	}
}

// echoPacketConn returns every sent datagram as received from its dst.
type echoPacketConn struct {
	ch chan struct {
		dst     uotAddress
		payload []byte
	}
	once sync.Once
}

func (c *echoPacketConn) Send(dst uotAddress, payload []byte) error {
	cp := make([]byte, len(payload))
	copy(cp, payload)
	c.ch <- struct {
		dst     uotAddress
		payload []byte
	}{dst, cp}
	return nil
}

func (c *echoPacketConn) Recv() (uotAddress, []byte, error) {
	pkt, ok := <-c.ch
	if !ok {
		return uotAddress{}, nil, net.ErrClosed
	}
	return pkt.dst, pkt.payload, nil
}

func (c *echoPacketConn) Close() error {
	c.once.Do(func() { close(c.ch) })
	return nil
}

func uotFrame(dst uotAddress, payload []byte) []byte {
	frame := appendUoTAddress(nil, dst)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
	return append(frame, payload...)
}

func TestRelayUoTV2(t *testing.T) {
	clientR, clientW := io.Pipe()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		_, _, err := relayUoT(clientR, &out, nil, func() { _ = clientR.Close() },
			&echoPacketConn{ch: make(chan struct {
				dst     uotAddress
				payload []byte
			}, 4)}, 2, 0, nil)
		done <- err
	}()
	// v2 request header: connect=0 + SOCKS hint, then an address frame.
	req := []byte{0}
	req = appendSOCKSAddress(req, uotAddress{host: "8.8.8.8", port: 53})
	req = append(req, uotFrame(uotAddress{host: "8.8.8.8", port: 53}, []byte("query"))...)
	if _, err := clientW.Write(req); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for out.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	_ = clientW.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := uotFrame(uotAddress{host: "8.8.8.8", port: 53}, []byte("query"))
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("response frame = %x, want %x", out.Bytes(), want)
	}
}

func TestRelayUoTLegacy(t *testing.T) {
	clientR, clientW := io.Pipe()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		_, _, err := relayUoT(clientR, &out, nil, func() { _ = clientR.Close() },
			&echoPacketConn{ch: make(chan struct {
				dst     uotAddress
				payload []byte
			}, 4)}, 1, 0, nil)
		done <- err
	}()
	if _, err := clientW.Write(uotFrame(uotAddress{host: "1.1.1.1", port: 53}, []byte("q"))); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for out.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	_ = clientW.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := uotFrame(uotAddress{host: "1.1.1.1", port: 53}, []byte("q"))
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("response frame = %x, want %x", out.Bytes(), want)
	}
}

func TestPaddingRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := &paddingWriter{w: &buf}
	payload := []byte("hello uot stream, this crosses record boundaries in the reader")
	for range NumFirstPaddings + 2 {
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	r := &paddingReader{r: &buf}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat(payload, NumFirstPaddings+2)
	if !bytes.Equal(got, want) {
		t.Fatalf("padding round trip mismatch: %d vs %d bytes", len(got), len(want))
	}
}
