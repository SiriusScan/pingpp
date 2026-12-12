// Package tcp provides TCP connection probe functionality.
// It attempts connections to common ports to detect host liveliness.
package tcp

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/SiriusScan/pingpp/pkg/probes"
)

// DefaultPorts are the standard ports for TCP probing.
var DefaultPorts = []int{22, 80, 443}

// Probe implements the probes.Probe interface using TCP connections.
type Probe struct {
	ports   []int
	timeout time.Duration
}

// New creates a new TCP probe.
func New(ports []int, timeout time.Duration) *Probe {
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Probe{
		ports:   ports,
		timeout: timeout,
	}
}

// Name returns the probe type identifier.
func (p *Probe) Name() string {
	return "tcp"
}

// Probe executes TCP connection attempts to the target.
func (p *Probe) Probe(ctx context.Context, target string) (probes.ProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	result := probes.NewProbeResult()
	result.Protocol = "tcp"

	dialer := net.Dialer{Timeout: p.timeout}

	// Try each port until one succeeds.
	// Only an actual TCP connection proves host liveliness; RST (connection
	// refused) and timeout errors are ignored because gateways/routers may
	// respond with RST for non-existent hosts.
	for _, port := range p.ports {
		select {
		case <-ctx.Done():
			result.Error = "context cancelled"
			return result, nil
		default:
		}

		addr := net.JoinHostPort(target, strconv.Itoa(port))
		start := time.Now()

		conn, err := dialer.DialContext(ctx, "tcp", addr)
		latency := time.Since(start)

		if err == nil {
			// Connection successful - host is definitely alive.
			// Standard userspace TCP connect cannot observe the peer's incoming
			// SYN-ACK IP TTL (IP_TTL only reads our local outgoing TTL), so
			// leave TTL at 0 (unknown) to avoid misclassifying hosts as Linux.
			result.Success = true
			result.Port = port
			result.Latency = latency
			result.TTL = 0
			result.Details["connected_port"] = strconv.Itoa(port)
			_ = conn.Close()
			return result, nil
		}

		if ctx.Err() != nil {
			result.Error = "context cancelled"
			return result, nil
		}
	}

	// No ports responded
	result.Success = false
	result.Error = "no ports responded"
	return result, nil
}
