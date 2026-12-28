package forwardproxy

// sing-box UDP-over-TCP (UoT) decapsulation.
//
// Naive clients with udp-over-tcp open a CONNECT tunnel to a magic
// destination (sp.v2.udp-over-tcp.arpa:0, or sp.udp-over-tcp.arpa:0 for
// the legacy version) and frame datagrams inside the stream. This is
// not MASQUE CONNECT-UDP, and the two are not compatible.
//
// Wire format (sing common/uot):
//   v2:     [connect byte][destination in SOCKS address format]
//           connect == 0: every datagram is [address][2-byte len][payload]
//           connect != 0: fixed destination, datagrams are [2-byte len][payload]
//   legacy: no request header, datagrams are [address][2-byte len][payload]
// The address format in datagram frames is UoT's own: type 0 = IPv4,
// 1 = IPv6, 2 = domain (1-byte length + name), then a 2-byte port.
// Responses use the same framing as requests.
//
// Decapsulated datagrams are forwarded through the upstream proxy when
// it is SOCKS5 (UDP ASSOCIATE), so they still pass the upstream's
// routing rules. With no upstream they are sent directly, subject to
// the same ACL and allowed_ports checks as CONNECT targets. An HTTP(S)
// upstream cannot carry UDP and is rejected.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

const (
	uotMagicV2     = "sp.v2.udp-over-tcp.arpa"
	uotMagicLegacy = "sp.udp-over-tcp.arpa"

	maxUDPPayloadSize = 65535
	paddingHeaderSize = 3 // naive padding record header
)

// uotVersion returns 2 or 1 if host is a UoT magic destination, else 0.
func uotVersion(host string) int {
	switch strings.ToLower(host) {
	case uotMagicV2:
		return 2
	case uotMagicLegacy:
		return 1
	}
	return 0
}

type uotAddress struct {
	host string // IP literal or domain
	port int
}

func (a uotAddress) String() string {
	return net.JoinHostPort(a.host, strconv.Itoa(a.port))
}

// readUoTAddress reads one address in UoT frame format.
func readUoTAddress(r io.Reader) (uotAddress, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return uotAddress{}, err
	}
	var host string
	switch atyp[0] {
	case 0: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return uotAddress{}, err
		}
		host = net.IP(b[:]).String()
	case 1: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return uotAddress{}, err
		}
		host = net.IP(b[:]).String()
	case 2: // domain
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return uotAddress{}, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return uotAddress{}, err
		}
		host = string(b)
	default:
		return uotAddress{}, fmt.Errorf("unknown UoT address type %d", atyp[0])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return uotAddress{}, err
	}
	return uotAddress{host: host, port: int(binary.BigEndian.Uint16(p[:]))}, nil
}

func appendUoTAddress(dst []byte, addr uotAddress) []byte {
	if ip := net.ParseIP(addr.host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, 0)
			dst = append(dst, ip4...)
		} else {
			dst = append(dst, 1)
			dst = append(dst, ip.To16()...)
		}
	} else {
		name := addr.host
		if len(name) > 255 {
			name = name[:255]
		}
		dst = append(dst, 2, byte(len(name)))
		dst = append(dst, name...)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(addr.port))
}

// readSOCKSAddress reads one address in SOCKS5 format (types 1/3/4).
func readSOCKSAddress(r io.Reader) (uotAddress, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return uotAddress{}, err
	}
	var host string
	switch atyp[0] {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return uotAddress{}, err
		}
		host = net.IP(b[:]).String()
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return uotAddress{}, err
		}
		host = net.IP(b[:]).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return uotAddress{}, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return uotAddress{}, err
		}
		host = string(b)
	default:
		return uotAddress{}, fmt.Errorf("unknown SOCKS address type %d", atyp[0])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return uotAddress{}, err
	}
	return uotAddress{host: host, port: int(binary.BigEndian.Uint16(p[:]))}, nil
}

func appendSOCKSAddress(dst []byte, addr uotAddress) []byte {
	if ip := net.ParseIP(addr.host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, 1)
			dst = append(dst, ip4...)
		} else {
			dst = append(dst, 4)
			dst = append(dst, ip.To16()...)
		}
	} else {
		name := addr.host
		if len(name) > 255 {
			name = name[:255]
		}
		dst = append(dst, 3, byte(len(name)))
		dst = append(dst, name...)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(addr.port))
}

// datagramConn is the datagram side of a UoT session.
type datagramConn interface {
	Send(dst uotAddress, payload []byte) error
	Recv() (src uotAddress, payload []byte, err error)
	Close() error
}

// --- SOCKS5 UDP ASSOCIATE upstream ---

type socksPacketConn struct {
	control net.Conn
	udp     *net.UDPConn
	relay   *net.UDPAddr
}

func (h *Handler) dialSocksPacketConn() (*socksPacketConn, error) {
	upstream := h.upstream
	hostPort := upstream.Host
	if upstream.Port() == "" {
		hostPort = net.JoinHostPort(upstream.Hostname(), "1080")
	}
	dialer := &net.Dialer{Timeout: time.Duration(h.DialTimeout)}
	control, err := dialer.Dial("tcp", hostPort)
	if err != nil {
		return nil, fmt.Errorf("dial socks upstream: %w", err)
	}
	fail := func(err error) (*socksPacketConn, error) {
		_ = control.Close()
		return nil, err
	}
	_ = control.SetDeadline(time.Now().Add(time.Duration(h.DialTimeout)))

	var username, password string
	if upstream.User != nil {
		username = upstream.User.Username()
		password, _ = upstream.User.Password()
	}
	if username != "" {
		if _, err := control.Write([]byte{5, 2, 0, 2}); err != nil {
			return fail(err)
		}
	} else {
		if _, err := control.Write([]byte{5, 1, 0}); err != nil {
			return fail(err)
		}
	}
	var greeting [2]byte
	if _, err := io.ReadFull(control, greeting[:]); err != nil {
		return fail(err)
	}
	if greeting[0] != 5 {
		return fail(fmt.Errorf("socks upstream: bad version %d", greeting[0]))
	}
	switch greeting[1] {
	case 0: // no auth
	case 2: // username/password
		if username == "" {
			return fail(errors.New("socks upstream requires authentication"))
		}
		req := []byte{1, byte(len(username))}
		req = append(req, username...)
		req = append(req, byte(len(password)))
		req = append(req, password...)
		if _, err := control.Write(req); err != nil {
			return fail(err)
		}
		var authReply [2]byte
		if _, err := io.ReadFull(control, authReply[:]); err != nil {
			return fail(err)
		}
		if authReply[1] != 0 {
			return fail(errors.New("socks upstream authentication failed"))
		}
	default:
		return fail(fmt.Errorf("socks upstream: no acceptable auth method (%d)", greeting[1]))
	}

	// UDP ASSOCIATE with a wildcard client address.
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return fail(err)
	}
	var replyHead [3]byte
	if _, err := io.ReadFull(control, replyHead[:]); err != nil {
		return fail(err)
	}
	if replyHead[0] != 5 || replyHead[1] != 0 {
		return fail(fmt.Errorf("socks upstream UDP ASSOCIATE failed: reply %d", replyHead[1]))
	}
	relayAddr, err := readSOCKSAddress(control)
	if err != nil {
		return fail(err)
	}
	_ = control.SetDeadline(time.Time{})

	relayHost := relayAddr.host
	if ip := net.ParseIP(relayHost); ip != nil && ip.IsUnspecified() {
		relayHost = upstream.Hostname()
	}
	relayUDP, err := net.ResolveUDPAddr("udp", net.JoinHostPort(relayHost, strconv.Itoa(relayAddr.port)))
	if err != nil {
		return fail(err)
	}
	udp, err := net.DialUDP("udp", nil, relayUDP)
	if err != nil {
		return fail(err)
	}
	return &socksPacketConn{control: control, udp: udp, relay: relayUDP}, nil
}

func (c *socksPacketConn) Send(dst uotAddress, payload []byte) error {
	buf := make([]byte, 0, 3+1+1+len(dst.host)+2+len(payload))
	buf = append(buf, 0, 0, 0) // RSV, FRAG
	buf = appendSOCKSAddress(buf, dst)
	buf = append(buf, payload...)
	_, err := c.udp.Write(buf)
	return err
}

func (c *socksPacketConn) Recv() (uotAddress, []byte, error) {
	buf := make([]byte, maxUDPPayloadSize+512)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			return uotAddress{}, nil, err
		}
		if n < 4 {
			continue
		}
		if buf[2] != 0 { // fragmented datagrams are dropped
			continue
		}
		src, payload, err := parseSOCKSUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		return src, payload, nil
	}
}

func parseSOCKSUDPPacket(packet []byte) (uotAddress, []byte, error) {
	if len(packet) < 4 {
		return uotAddress{}, nil, errors.New("short socks UDP packet")
	}
	rest := packet[3:]
	var host string
	var addrLen int
	switch rest[0] {
	case 1:
		if len(rest) < 1+4+2 {
			return uotAddress{}, nil, errors.New("short socks UDP packet")
		}
		host = net.IP(rest[1:5]).String()
		addrLen = 1 + 4 + 2
	case 4:
		if len(rest) < 1+16+2 {
			return uotAddress{}, nil, errors.New("short socks UDP packet")
		}
		host = net.IP(rest[1:17]).String()
		addrLen = 1 + 16 + 2
	case 3:
		if len(rest) < 2 {
			return uotAddress{}, nil, errors.New("short socks UDP packet")
		}
		nameLen := int(rest[1])
		if len(rest) < 1+1+nameLen+2 {
			return uotAddress{}, nil, errors.New("short socks UDP packet")
		}
		host = string(rest[2 : 2+nameLen])
		addrLen = 1 + 1 + nameLen + 2
	default:
		return uotAddress{}, nil, fmt.Errorf("unknown SOCKS address type %d", rest[0])
	}
	port := int(binary.BigEndian.Uint16(rest[addrLen-2 : addrLen]))
	return uotAddress{host: host, port: port}, rest[addrLen:], nil
}

func (c *socksPacketConn) Close() error {
	_ = c.control.Close()
	return c.udp.Close()
}

// --- Direct UDP (no upstream), with ACL checks ---

type directPacketConn struct {
	h     *Handler
	udp   *net.UDPConn
	mu    sync.Mutex
	cache map[string]*net.UDPAddr // destination -> resolved allowed address
}

func (h *Handler) dialDirectPacketConn() (*directPacketConn, error) {
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return &directPacketConn{h: h, udp: udp, cache: make(map[string]*net.UDPAddr)}, nil
}

func (c *directPacketConn) resolve(dst uotAddress) (*net.UDPAddr, error) {
	key := dst.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	if addr, ok := c.cache[key]; ok {
		return addr, nil
	}
	if !c.h.portIsAllowed(strconv.Itoa(dst.port)) {
		return nil, fmt.Errorf("port %d is not allowed", dst.port)
	}
	for _, rule := range c.h.aclRules {
		if _, ok := rule.(*aclDomainRule); ok {
			switch rule.tryMatch(nil, dst.host) {
			case aclDecisionDeny:
				return nil, fmt.Errorf("disallowed host %s", dst.host)
			case aclDecisionAllow:
				goto allowed
			}
		}
	}
allowed:
	ips, err := net.LookupIP(dst.host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if c.h.hostIsAllowed(dst.host, ip) {
			addr := &net.UDPAddr{IP: ip, Port: dst.port}
			c.cache[key] = addr
			return addr, nil
		}
	}
	return nil, fmt.Errorf("no allowed IP addresses for %s", dst.host)
}

func (c *directPacketConn) Send(dst uotAddress, payload []byte) error {
	addr, err := c.resolve(dst)
	if err != nil {
		return err
	}
	_, err = c.udp.WriteToUDP(payload, addr)
	return err
}

func (c *directPacketConn) Recv() (uotAddress, []byte, error) {
	buf := make([]byte, maxUDPPayloadSize)
	n, addr, err := c.udp.ReadFromUDP(buf)
	if err != nil {
		return uotAddress{}, nil, err
	}
	return uotAddress{host: addr.IP.String(), port: addr.Port}, buf[:n], nil
}

func (c *directPacketConn) Close() error { return c.udp.Close() }

// --- Naive padding stream wrappers ---
//
// The first NumFirstPaddings records in each direction carry a 3-byte
// header [payload length][padding length] plus padding bytes, as in
// dualStream's RemovePadding/AddPadding.

type paddingReader struct {
	r       io.Reader
	records int
	buf     []byte
	off     int
	err     error
}

func (p *paddingReader) Read(out []byte) (int, error) {
	for p.off >= len(p.buf) {
		if p.err != nil {
			return 0, p.err
		}
		if p.records >= NumFirstPaddings {
			return p.r.Read(out)
		}
		var header [paddingHeaderSize]byte
		if _, err := io.ReadFull(p.r, header[:]); err != nil {
			p.err = err
			return 0, err
		}
		payloadSize := int(header[0])<<8 | int(header[1])
		paddingSize := int(header[2])
		p.buf = make([]byte, payloadSize)
		if _, err := io.ReadFull(p.r, p.buf); err != nil {
			p.err = err
			return 0, err
		}
		if paddingSize > 0 {
			if _, err := io.CopyN(io.Discard, p.r, int64(paddingSize)); err != nil {
				p.err = err
				return 0, err
			}
		}
		p.records++
		p.off = 0
	}
	n := copy(out, p.buf[p.off:])
	p.off += n
	return n, nil
}

type paddingWriter struct {
	w       io.Writer
	records int
}

func (p *paddingWriter) Write(payload []byte) (int, error) {
	if p.records >= NumFirstPaddings {
		return p.w.Write(payload)
	}
	// One padded record per write; split oversized payloads.
	written := 0
	for len(payload) > 0 && p.records < NumFirstPaddings {
		chunk := payload
		if len(chunk) > 65535 {
			chunk = chunk[:65535]
		}
		paddingSize := rand.Intn(256)
		record := make([]byte, paddingHeaderSize+len(chunk)+paddingSize)
		record[0] = byte(len(chunk) >> 8)
		record[1] = byte(len(chunk))
		record[2] = byte(paddingSize)
		copy(record[paddingHeaderSize:], chunk)
		if err := writeFull(p.w, record); err != nil {
			return written, err
		}
		written += len(chunk)
		payload = payload[len(chunk):]
		p.records++
	}
	if len(payload) > 0 {
		n, err := p.w.Write(payload)
		return written + n, err
	}
	return written, nil
}

// serveUoT handles a CONNECT to a UoT magic destination. The 200
// response has already been written and flushed by ServeHTTP (CONNECT
// fast open), as for ordinary tunnels.
func (h *Handler) serveUoT(w http.ResponseWriter, r *http.Request, version int) error {
	var pkt datagramConn
	var mode string
	var err error
	switch {
	case h.upstream == nil:
		pkt, err = h.dialDirectPacketConn()
		mode = "direct"
	case h.upstream.Scheme == "socks5" || h.upstream.Scheme == "socks5h":
		pkt, err = h.dialSocksPacketConn()
		mode = "socks5 upstream " + h.upstream.Host
	default:
		return caddyhttp.Error(http.StatusNotImplemented,
			fmt.Errorf("UDP-over-TCP cannot be routed through a %s upstream proxy", h.upstream.Scheme))
	}
	if err != nil {
		if h.logger != nil {
			h.logger.Info("UoT tunnel setup failed", zap.Error(err))
		}
		return caddyhttp.Error(http.StatusBadGateway, err)
	}
	defer pkt.Close()

	var clientReader io.Reader
	var clientWriter io.Writer
	var flush func() error
	var closeClient func()
	if r.ProtoMajor == 1 {
		clientConn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return caddyhttp.Error(http.StatusInternalServerError,
				fmt.Errorf("hijack failed: %v", err))
		}
		defer clientConn.Close()
		if err := brw.Flush(); err != nil {
			return err
		}
		clientReader = clientConn
		if n := brw.Reader.Buffered(); n > 0 {
			rbuf, _ := brw.Peek(n)
			buffered := make([]byte, n)
			copy(buffered, rbuf)
			_, _ = brw.Discard(n)
			clientReader = &prefixReader{prefix: buffered, r: clientConn}
		}
		clientWriter = clientConn
		flush = func() error { return nil }
		closeClient = func() { _ = clientConn.Close() }
	} else {
		defer r.Body.Close()
		clientReader = r.Body
		clientWriter = w
		controller := http.NewResponseController(w)
		flush = controller.Flush
		closeClient = func() { _ = r.Body.Close() }
		if r.Header.Get("Padding") != "" {
			clientReader = &paddingReader{r: clientReader}
			clientWriter = &paddingWriter{w: clientWriter}
		}
	}

	if h.logger != nil {
		h.logger.Info("UoT tunnel established",
			zap.Int("version", version),
			zap.String("mode", mode),
			zap.String("client", r.RemoteAddr))
	}
	start := time.Now()
	sent, received, err := relayUoT(clientReader, clientWriter, flush, closeClient, pkt, version, h.idleTimeout(), h.logger)
	if h.logger != nil {
		h.logger.Info("UoT tunnel closed",
			zap.Int("version", version),
			zap.Int64("packets_sent", sent),
			zap.Int64("packets_received", received),
			zap.Duration("duration", time.Since(start)))
	}
	return err
}

type prefixReader struct {
	prefix []byte
	r      io.Reader
}

func (p *prefixReader) Read(out []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(out, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.r.Read(out)
}

// relayUoT runs one UoT session until either side ends or the idle
// timeout fires. It returns datagram counts in each direction.
func relayUoT(clientReader io.Reader, clientWriter io.Writer, flush func() error, closeClient func(),
	pkt datagramConn, version int, idleTimeout time.Duration, logger *zap.Logger) (sent, received int64, err error) {

	fixedDst := uotAddress{}
	lengthFramed := false
	if version == 2 {
		var connect [1]byte
		if _, err := io.ReadFull(clientReader, connect[:]); err != nil {
			return 0, 0, err
		}
		hint, err := readSOCKSAddress(clientReader)
		if err != nil {
			return 0, 0, err
		}
		fixedDst = hint
		lengthFramed = connect[0] != 0
	}

	activity := &idleActivity{}
	activity.touch()
	var sentCount, receivedCount atomic.Int64
	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = pkt.Close()
			if closeClient != nil {
				closeClient()
			}
		})
	}
	stop := make(chan struct{})
	defer close(stop)
	if idleTimeout > 0 {
		go activity.watchdog(idleTimeout, stop, func() {
			if logger != nil {
				logger.Info("closing idle UoT tunnel",
					zap.Duration("idle_timeout", idleTimeout))
			}
			closeAll()
		})
	}

	clientErr := make(chan error, 1)
	go func() {
		err := uotClientToPackets(clientReader, pkt, lengthFramed, fixedDst, activity, &sentCount)
		clientErr <- err
		closeAll()
	}()

	recvErr := uotPacketsToClient(clientWriter, flush, pkt, lengthFramed, activity, &receivedCount)
	closeAll()
	cErr := <-clientErr

	sent, received = sentCount.Load(), receivedCount.Load()
	// Whichever side ended first owns the error; closes we induced on
	// the other side are secondary.
	if cErr != nil && !errors.Is(cErr, io.EOF) && !errors.Is(cErr, net.ErrClosed) {
		// A client stream reset after datagrams flowed is a normal end.
		if sent == 0 && received == 0 {
			return sent, received, cErr
		}
		return sent, received, nil
	}
	if recvErr != nil && !errors.Is(recvErr, net.ErrClosed) && sent == 0 && received == 0 {
		return sent, received, recvErr
	}
	return sent, received, nil
}

func uotClientToPackets(r io.Reader, pkt datagramConn, lengthFramed bool, fixedDst uotAddress,
	activity *idleActivity, count *atomic.Int64) error {
	for {
		dst := fixedDst
		if !lengthFramed {
			addr, err := readUoTAddress(r)
			if err != nil {
				return err
			}
			dst = addr
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return err
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(r, payload); err != nil {
			return err
		}
		activity.touch()
		if err := pkt.Send(dst, payload); err != nil {
			// A single undeliverable datagram (ACL, unreachable) must
			// not tear down the session, mirroring UDP semantics.
			continue
		}
		count.Add(1)
	}
}

func uotPacketsToClient(w io.Writer, flush func() error, pkt datagramConn, lengthFramed bool,
	activity *idleActivity, count *atomic.Int64) error {
	for {
		src, payload, err := pkt.Recv()
		if err != nil {
			return err
		}
		activity.touch()
		frame := make([]byte, 0, len(payload)+32)
		if !lengthFramed {
			frame = appendUoTAddress(frame, src)
		}
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
		frame = append(frame, payload...)
		if err := writeFull(w, frame); err != nil {
			return err
		}
		if flush != nil {
			if err := flush(); err != nil {
				return err
			}
		}
		count.Add(1)
	}
}
