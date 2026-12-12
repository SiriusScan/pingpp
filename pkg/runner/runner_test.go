package runner

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/pingpp/fingerprint"
	"github.com/SiriusScan/pingpp/pkg/probes"
)

type blockingProbe struct {
	name    string
	started chan struct{}
	calls   atomic.Int32
}

func (b *blockingProbe) Name() string {
	return b.name
}

func (b *blockingProbe) Probe(ctx context.Context, target string) (probes.ProbeResult, error) {
	b.calls.Add(1)
	if b.started != nil {
		select {
		case <-b.started:
		default:
			close(b.started)
		}
	}
	<-ctx.Done()
	res := probes.NewProbeResult()
	res.Protocol = b.name
	res.Error = "context cancelled"
	return res, nil
}

func TestResultStringFormatsTTL(t *testing.T) {
	tests := []struct {
		name     string
		ttl      int
		wantPart string
	}{
		{"linux ttl 64", 64, "TTL:64"},
		{"windows ttl 128", 128, "TTL:128"},
		{"cisco ttl 255", 255, "TTL:255"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewResult("192.168.1.10")
			r.IsAlive = true
			r.OSFamily = "linux"
			r.TTL = tt.ttl

			got := r.String()
			if !strings.Contains(got, tt.wantPart) {
				t.Errorf("Result.String() = %q, want substring %q", got, tt.wantPart)
			}
		})
	}

	t.Run("zero ttl omitted", func(t *testing.T) {
		r := NewResult("192.168.1.10")
		r.IsAlive = true
		r.OSFamily = "unknown"
		r.TTL = 0

		got := r.String()
		if strings.Contains(got, "TTL:") {
			t.Errorf("Result.String() = %q, did not expect TTL field when TTL=0", got)
		}
	})
}

func TestRunnerContextCancellation(t *testing.T) {
	t.Run("pre-cancelled context skips probing", func(t *testing.T) {
		opts := DefaultOptions()
		opts.Targets = []string{"127.0.0.1"}
		opts.ProbeTypes = []string{"tcp"}
		opts.Threads = 1

		r, err := NewRunner(opts)
		if err != nil {
			t.Fatalf("NewRunner() error: %v", err)
		}
		defer r.Close()

		p := &blockingProbe{name: "mock"}
		r.probes = []probes.Probe{p}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		err = r.RunEnumeration(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunEnumeration() error = %v, want context.Canceled", err)
		}
		if p.calls.Load() != 0 {
			t.Errorf("blocking probe was called %d times on cancelled context, want 0", p.calls.Load())
		}
	})

	t.Run("mid-flight cancellation stops running probe and skips remaining probes", func(t *testing.T) {
		opts := DefaultOptions()
		opts.Targets = []string{"127.0.0.1"}
		opts.ProbeTypes = []string{"tcp"}
		opts.Threads = 1

		r, err := NewRunner(opts)
		if err != nil {
			t.Fatalf("NewRunner() error: %v", err)
		}
		defer r.Close()

		first := &blockingProbe{name: "first", started: make(chan struct{})}
		second := &blockingProbe{name: "second"}
		r.probes = []probes.Probe{first, second}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- r.RunEnumeration(ctx)
		}()

		select {
		case <-first.started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first probe to start")
		}

		cancel()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("RunEnumeration() error = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RunEnumeration() did not return promptly after context cancellation")
		}

		if second.calls.Load() != 0 {
			t.Errorf("second probe was called %d times after cancellation, want 0", second.calls.Load())
		}
	})
}

func TestRunnerTCPProbeDoesNotMisclassifyAsLinux(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	if fingerprint.IsOSSpecificPort(port) {
		t.Skipf("ephemeral port %d happens to be an OS-specific indicator port", port)
	}

	opts := DefaultOptions()
	opts.Targets = []string{"127.0.0.1"}
	opts.ProbeTypes = []string{"tcp"}
	opts.TCPPorts = []int{port}
	opts.DisableICMP = true
	opts.Timeout = 2 * time.Second
	opts.Threads = 1

	var got *Result
	opts.OnResult = func(res *Result) {
		got = res
	}

	r, err := NewRunner(opts)
	if err != nil {
		t.Fatalf("NewRunner() error: %v", err)
	}
	defer r.Close()

	if err := r.RunEnumeration(context.Background()); err != nil {
		t.Fatalf("RunEnumeration() error: %v", err)
	}
	if got == nil {
		t.Fatal("OnResult was not called")
	}
	if !got.IsAlive {
		t.Errorf("IsAlive = false, want true")
	}
	if got.TTL != 0 {
		t.Errorf("TTL = %d, want 0", got.TTL)
	}
	if got.OSFamily != "unknown" {
		t.Errorf("OSFamily = %q, want %q (TCP-only connect must not misclassify as linux)", got.OSFamily, "unknown")
	}
}
