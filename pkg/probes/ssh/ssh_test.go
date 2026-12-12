package ssh

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestParseSSHBannerWindows(t *testing.T) {
	info := ParseSSHBanner("SSH-2.0-OpenSSH_for_Windows_8.1")
	if info.Family != "windows" {
		t.Errorf("Family = %q, want %q", info.Family, "windows")
	}
	if info.Version != "Windows (OpenSSH 8.1)" {
		t.Errorf("Version = %q, want %q", info.Version, "Windows (OpenSSH 8.1)")
	}
}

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
		_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"))
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	probe := NewWithPort(port, 2*time.Second)
	res, err := probe.Probe(context.Background(), "::1")
	if err != nil {
		t.Fatalf("Probe(::1) returned unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("Probe(::1) Success = false (err=%q), want true", res.Error)
	}
	if res.Details["os_family"] != "linux" {
		t.Errorf("Details[os_family] = %q, want %q", res.Details["os_family"], "linux")
	}
}
