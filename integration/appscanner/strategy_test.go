package appscanner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/SiriusScan/pingpp/pkg/probes"
	"github.com/SiriusScan/pingpp/pkg/runner"
)

func TestToFingerprintResultHopsFormatting(t *testing.T) {
	tests := []struct {
		name           string
		ttl            int
		wantHops       string
		wantConfidence string
	}{
		{
			name:           "zero hops linux",
			ttl:            64,
			wantHops:       "0",
			wantConfidence: "low",
		},
		{
			name:           "single digit hops (9)",
			ttl:            55,
			wantHops:       "9",
			wantConfidence: "low",
		},
		{
			name:           "10 hops linux (would corrupt to ':' with rune math)",
			ttl:            54,
			wantHops:       "10",
			wantConfidence: "low",
		},
		{
			name:           "12 hops linux (would corrupt to '<' with rune math)",
			ttl:            52,
			wantHops:       "12",
			wantConfidence: "low",
		},
		{
			name:           "10 hops windows",
			ttl:            118,
			wantHops:       "10",
			wantConfidence: "low",
		},
		{
			name:           "25 hops cisco (would corrupt to 'I' with rune math)",
			ttl:            230,
			wantHops:       "25",
			wantConfidence: "low",
		},
		{
			name:           "unknown TTL from TCP-only probe",
			ttl:            0,
			wantHops:       "0",
			wantConfidence: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanResult := runner.NewResult("10.0.0.1")
			scanResult.IsAlive = true
			scanResult.TTL = tt.ttl
			scanResult.OSFamily = "linux"
			if tt.ttl == 0 {
				scanResult.OSFamily = "unknown"
			}
			scanResult.Probes = []probes.ProbeResult{
				{
					Success:  true,
					Protocol: "icmp",
					TTL:      tt.ttl,
					Details:  map[string]string{},
				},
			}

			got := toFingerprintResult(scanResult)
			if got.Details["hops"] != tt.wantHops {
				t.Errorf("Details[hops] = %q, want %q", got.Details["hops"], tt.wantHops)
			}
			if got.Details["confidence"] != tt.wantConfidence {
				t.Errorf("Details[confidence] = %q, want %q", got.Details["confidence"], tt.wantConfidence)
			}
		})
	}
}

func TestFingerprintWithContextCancellation(t *testing.T) {
	t.Run("pre-cancelled context returns context.Canceled immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		strategy := NewStrategyWithOptions([]string{"tcp"}, 5*time.Second, true)
		start := time.Now()
		_, err := strategy.FingerprintWithContext(ctx, "192.0.2.1")
		elapsed := time.Since(start)

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("FingerprintWithContext() error = %v, want context.Canceled", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("FingerprintWithContext() took %v, expected immediate return", elapsed)
		}
	})

	t.Run("expired deadline context returns context.DeadlineExceeded immediately", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		strategy := NewStrategyWithOptions([]string{"tcp"}, 5*time.Second, true)
		start := time.Now()
		_, err := strategy.FingerprintWithContext(ctx, "192.0.2.1")
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("FingerprintWithContext() error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("FingerprintWithContext() took %v, expected immediate return", elapsed)
		}
	})

	t.Run("mid-flight cancellation interrupts scan before strategy timeout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(100*time.Millisecond, cancel)
		defer timer.Stop()

		strategy := NewStrategyWithOptions([]string{"tcp"}, 5*time.Second, true)
		start := time.Now()
		_, err := strategy.FingerprintWithContext(ctx, "192.0.2.1")
		elapsed := time.Since(start)

		if elapsed > 2*time.Second {
			t.Errorf("FingerprintWithContext() took %v, expected cancellation well before p.Timeout*5", elapsed)
		}
		if ctx.Err() != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("FingerprintWithContext() error = %v after ctx cancel, want context.Canceled", err)
		}
	})
}
