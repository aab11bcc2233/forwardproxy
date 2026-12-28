package forwardproxy

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestDualStreamIdleTimeoutClosesTunnel(t *testing.T) {
	target, peer := net.Pipe()
	defer peer.Close()
	clientReader, clientWriter := io.Pipe()
	defer clientWriter.Close()
	done := make(chan error, 1)
	go func() {
		done <- dualStream(target, clientReader, io.Discard, false, 100*time.Millisecond, nil)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dualStream did not return after idle timeout")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("peer read succeeded, want closed target")
	}
}

func TestDualStreamIdleTimeoutResetByActivity(t *testing.T) {
	target, peer := net.Pipe()
	defer peer.Close()
	clientReader, clientWriter := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- dualStream(target, clientReader, io.Discard, false, 300*time.Millisecond, nil)
	}()
	for range 5 {
		time.Sleep(100 * time.Millisecond)
		if _, err := clientWriter.Write([]byte("x")); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); err != nil {
			t.Fatalf("peer read: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("dualStream returned early: %v", err)
		default:
		}
	}
	_ = clientWriter.Close()
	_ = peer.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dualStream did not return after client close")
	}
}
