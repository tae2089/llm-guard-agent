package otel

import (
	"context"
	"log"
	"net/http"
	"runtime"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// MonitorBridge defines the interface for syncing Trace IDs to eBPF.
type MonitorBridge interface {
	UpdateTraceMap(tid uint32, traceID [16]byte) error
	RemoveTraceMap(tid uint32) error
}

// Bridge handles the synchronization between OTel Trace Context and eBPF maps.
type Bridge struct {
	monitor MonitorBridge
}

func NewBridge(monitor MonitorBridge) *Bridge {
	return &Bridge{monitor: monitor}
}

// TraceHTTPClient wraps a http.Client to inject TraceParent headers and link TraceID with TID in eBPF.
// It returns a shallow copy of the client to avoid mutating shared instances like http.DefaultClient.
func (b *Bridge) TraceHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}

	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}

	// Create a shallow copy to prevent mutating the original client (especially DefaultClient)
	newClient := *client
	newClient.Transport = &roundTripper{
		base:    transport,
		monitor: b.monitor,
	}

	return &newClient
}

type roundTripper struct {
	base    http.RoundTripper
	monitor MonitorBridge
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	span := trace.SpanFromContext(ctx)

	// Inject traceparent header
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	// If we have an active trace, link it with the current OS thread ID for eBPF
	if span.SpanContext().HasTraceID() && rt.monitor != nil {
		// Lock the goroutine to the current OS thread
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tid := getTID()
		traceID := span.SpanContext().TraceID()

		// Update eBPF map: TID -> TraceID
		if err := rt.monitor.UpdateTraceMap(tid, traceID); err != nil {
			log.Printf("[BRIDGE] UpdateTraceMap failed for TID %d: %v", tid, err)
		}
		
		// Always ensure cleanup so OS thread IDs aren't leaked to future goroutines
		defer func() {
			if err := rt.monitor.RemoveTraceMap(tid); err != nil {
				log.Printf("[BRIDGE] RemoveTraceMap failed for TID %d: %v", tid, err)
			}
		}()
	}

	return rt.base.RoundTrip(req)
}

// ExecuteWithBridge executes a function while locking the OS thread and mapping TraceID to TID.
// Useful for non-HTTP actions like execve.
func (b *Bridge) ExecuteWithBridge(ctx context.Context, fn func() error) error {
	span := trace.SpanFromContext(ctx)

	if span.SpanContext().HasTraceID() && b.monitor != nil {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tid := getTID()
		traceID := span.SpanContext().TraceID()

		log.Printf("[BRIDGE] ExecuteWithBridge: Putting TraceID %s for TID %d", traceID.String(), tid)

		if err := b.monitor.UpdateTraceMap(tid, traceID); err != nil {
			log.Printf("[BRIDGE] UpdateTraceMap failed for TID %d: %v", tid, err)
		}
		
		// Always ensure cleanup so OS thread IDs aren't leaked to future goroutines
		defer func() {
			if err := b.monitor.RemoveTraceMap(tid); err != nil {
				log.Printf("[BRIDGE] RemoveTraceMap failed for TID %d: %v", tid, err)
			}
		}()
	}

	return fn()
}
