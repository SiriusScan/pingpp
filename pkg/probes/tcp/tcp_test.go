package tcp

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/SiriusScan/pingpp/fingerprint"
	"github.com/SiriusScan/pingpp/pkg/probes"
)

func listenLoopback(t *testing.T, network, address string) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, 0
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", ln.Addr())
	}
	return ln, tcpAddr.Port
}

func TestProbeIPv4LeavesTTLUnknown(t *testing.T) {
	ln, port := listenLoopback(t, "tcp4", "127.0.0.1:0")
	if ln == nil {
		t.Fatal("failed to start IPv4 loopback listener")
	}

	probe := New([]int{port}, 2*time.Second)
	res, err := probe.Probe(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatalf("Probe() returned unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("Probe() Success = false (err=%q), want true", res.Error)
	}
	if res.Port != port {
		t.Errorf("Probe() Port = %d, want %d", res.Port, port)
	}
	if res.TTL != 0 {
		t.Errorf("Probe() TTL = %d, want 0 (peer TTL is unobservable via userspace TCP connect)", res.TTL)
	}
	if got := res.Details["connected_port"]; got != strconv.Itoa(port) {
		t.Errorf("Details[connected_port] = %q, want %q", got, strconv.Itoa(port))
	}

	// Ensure aggregator does not falsely classify a generic TCP-only host as Linux.
	if !fingerprint.IsOSSpecificPort(port) {
		fp := fingerprint.AggregateFromProbes([]probes.ProbeResult{res}, []int{port})
		if fp.OSFamily != "unknown" {
			t.Errorf("AggregateFromProbes() OSFamily = %q, want %q", fp.OSFamily, "unknown")
		}
	}

	// Ensure a Windows host (e.g. SMB port 445) gets no conflicting Linux TTL evidence.
	winRes := res
	winRes.Port = 445
	fpWin := fingerprint.AggregateFromProbes([]probes.ProbeResult{winRes}, []int{445})
	if fpWin.OSFamily != "windows" {
		t.Errorf("AggregateFromProbes(port 445) OSFamily = %q, want %q", fpWin.OSFamily, "windows")
	}
	if fpWin.ConflictInfo != "" {
		t.Errorf("AggregateFromProbes(port 445) ConflictInfo = %q, want empty", fpWin.ConflictInfo)
	}
}

func TestProbeIPv6JoinHostPort(t *testing.T) {
	ln, port := listenLoopback(t, "tcp6", "[::1]:0")
	if ln == nil {
		t.Skip("IPv6 loopback [::1] is not available in this test environment")
	}

	probe := New([]int{port}, 2*time.Second)
	res, err := probe.Probe(context.Background(), "::1")
	if err != nil {
		t.Fatalf("Probe(::1) returned unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("Probe(::1) Success = false (err=%q), want true", res.Error)
	}
	if res.Port != port {
		t.Errorf("Probe(::1) Port = %d, want %d", res.Port, port)
	}
	if res.TTL != 0 {
		t.Errorf("Probe(::1) TTL = %d, want 0", res.TTL)
	}
	if got := res.Details["connected_port"]; got != strconv.Itoa(port) {
		t.Errorf("Details[connected_port] = %q, want %q", got, strconv.Itoa(port))
	}
}

func TestProbeContextCancellation(t *testing.T) {
	t.Run("pre-cancelled context returns immediately", func(t *testing.T) {
		ln, port := listenLoopback(t, "tcp4", "127.0.0.1:0")
		if ln == nil {
			t.Fatal("failed to start IPv4 loopback listener")
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		probe := New([]int{port}, 5*time.Second)
		start := time.Now()
		res, err := probe.Probe(ctx, "127.0.0.1")
		elapsed := time.Since(start)

		if err != nil {
			t.Fatalf("Probe() returned unexpected error: %v", err)
		}
		if res.Success {
			t.Error("Probe() Success = true on cancelled context, want false")
		}
		if res.Error != "context cancelled" {
			t.Errorf("Probe() Error = %q, want %q", res.Error, "context cancelled")
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("Probe() took %v on cancelled context, want immediate return", elapsed)
		}
	})

	t.Run("mid-flight context cancellation interrupts dial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		// Use RFC 5737 TEST-NET-1 with a large probe timeout so only ctx cancels quickly.
		probe := New([]int{81, 82, 83}, 5*time.Second)
		start := time.Now()
		res, err := probe.Probe(ctx, "192.0.2.1")
		elapsed := time.Since(start)

		if err != nil {
			t.Fatalf("Probe() returned unexpected error: %v", err)
		}
		if res.Success {
			t.Error("Probe() Success = true for unreachable target, want false")
		}
		if elapsed > 2*time.Second {
			t.Errorf("Probe() took %v, expected cancellation well before probe timeout", elapsed)
		}
	})
}
