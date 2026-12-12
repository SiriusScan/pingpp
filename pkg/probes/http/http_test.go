package http

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestProbeIPv6JoinHostPort(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback [::1] is not available in this test environment")
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nConnection: close\r\n\r\n"))
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	probe := NewWithPorts([]int{port}, 2*time.Second)
	res, err := probe.Probe(context.Background(), "::1")
	if err != nil {
		t.Fatalf("Probe(::1) returned unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("Probe(::1) Success = false (err=%q), want true", res.Error)
	}
	if res.Details["os_family"] != "windows" {
		t.Errorf("Details[os_family] = %q, want %q", res.Details["os_family"], "windows")
	}
	if res.Details["http_server"] != "Microsoft-IIS/10.0" {
		t.Errorf("Details[http_server] = %q, want %q", res.Details["http_server"], "Microsoft-IIS/10.0")
	}
}
