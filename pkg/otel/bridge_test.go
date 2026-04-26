package otel

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type mockMonitor struct {
	onUpdate func(tid uint32, traceID [16]byte)
	onRemove func(tid uint32)
}

func (m *mockMonitor) UpdateTraceMap(tid uint32, traceID [16]byte) error {
	if m.onUpdate != nil {
		m.onUpdate(tid, traceID)
	}
	return nil
}

func (m *mockMonitor) RemoveTraceMap(tid uint32) error {
	if m.onRemove != nil {
		m.onRemove(tid)
	}
	return nil
}

func TestContextBridge(t *testing.T) {
	var updateCalled bool
	var removeCalled bool

	// 1. Mock eBPF Monitor
	mock := &mockMonitor{
		onUpdate: func(tid uint32, traceID [16]byte) { updateCalled = true },
		onRemove: func(tid uint32) { removeCalled = true },
	}
	bridge := NewBridge(mock)

	// 2. Setup OTel Test Exporter
	exp := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithBatcher(exp))
	otel.SetTracerProvider(tp)

	tracer := otel.Tracer("test-tracer")
	ctx, span := tracer.Start(context.Background(), "test-span")
	defer span.End()

	traceID := span.SpanContext().TraceID()
	t.Logf("Testing with TraceID: %s", traceID)

	// 3. Test ExecuteWithBridge
	err := bridge.ExecuteWithBridge(ctx, func() error {
		return nil
	})

	if err != nil {
		t.Fatalf("ExecuteWithBridge failed: %v", err)
	}

	if !updateCalled {
		t.Error("UpdateTraceMap should have been called")
	}
	if !removeCalled {
		t.Error("RemoveTraceMap should have been called")
	}
}
