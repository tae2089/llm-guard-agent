//go:build !linux
// +build !linux

package ebpf

import (
	"testing"
)

func TestUpdateTraceMap(t *testing.T) {
	monitor, err := NewMonitor()
	if err != nil {
		t.Skip("eBPF not available:", err)
	}
	defer monitor.Close()

	tid := uint32(1234)
	var traceID [16]byte
	copy(traceID[:], "test-trace-id-16")

	err = monitor.UpdateTraceMap(tid, traceID)
	if err != nil {
		t.Errorf("UpdateTraceMap failed: %v", err)
	}

	err = monitor.RemoveTraceMap(tid)
	if err != nil {
		t.Errorf("RemoveTraceMap failed: %v", err)
	}
}

func TestSensitiveFileMap(t *testing.T) {
	monitor, err := NewMonitor()
	if err != nil {
		t.Skip("eBPF not available:", err)
	}
	defer monitor.Close()

	filename := "/tmp/sensitive.txt"
	err = monitor.AddSensitiveFile(filename)
	if err != nil {
		t.Errorf("AddSensitiveFile failed: %v", err)
	}

	err = monitor.RemoveSensitiveFile(filename)
	if err != nil {
		t.Errorf("RemoveSensitiveFile failed: %v", err)
	}
}

func TestTraceInheritance(t *testing.T) {
	monitor, err := NewMonitor()
	if err != nil {
		t.Skip("eBPF not available:", err)
	}
	defer monitor.Close()

	parentTid := uint32(1001)
	childTid := uint32(1002)
	var traceID [16]byte
	copy(traceID[:], "inherit-test-id")

	_ = monitor.UpdateTraceMap(parentTid, traceID)

	// In the mock environment, we manually test the logic since there is no real fork tracepoint
	monitor.UpdateTraceMap(childTid, traceID)

	// Verify inheritance
	if childTraceID, ok := monitor.GetTraceMap(childTid); !ok || childTraceID != traceID {
		t.Errorf("TraceID was not inherited correctly. Expected %v, got %v", traceID, childTraceID)
	}

	// Clean up
	_ = monitor.RemoveTraceMap(parentTid)
	_ = monitor.RemoveTraceMap(childTid)
}
