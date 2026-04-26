//go:build !linux
// +build !linux

package ebpf

import (
	"context"
	"log"
	"sync"
)

type Event struct {
	Pid     uint32
	Tid     uint32
	TraceID [16]byte
	Type    uint32
	Comm    [16]byte
	Data    [256]byte
}

type Monitor struct {
	mu       sync.Mutex
	traceMap map[uint32][16]byte
}

func NewMonitor() (*Monitor, error) {
	log.Println("[WARN] eBPF Monitor is only supported on Linux. Mocking implementation for non-Linux OS.")
	return &Monitor{
		traceMap: make(map[uint32][16]byte),
	}, nil
}

func (m *Monitor) Close() {}

func (m *Monitor) UpdateTraceMap(tid uint32, traceID [16]byte) error {
	log.Printf("[MOCK] Update eBPF Map: TID=%d, TraceID=%x", tid, traceID)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.traceMap[tid] = traceID
	return nil
}

func (m *Monitor) RemoveTraceMap(tid uint32) error {
	log.Printf("[MOCK] Remove eBPF Map: TID=%d", tid)
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.traceMap, tid)
	return nil
}

func (m *Monitor) GetTraceMap(tid uint32) ([16]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	traceID, ok := m.traceMap[tid]
	return traceID, ok
}

func (m *Monitor) AddSensitiveFile(filename string) error {
	log.Printf("[MOCK] Add Sensitive File: %s", filename)
	return nil
}

func (m *Monitor) RemoveSensitiveFile(filename string) error {
	log.Printf("[MOCK] Remove Sensitive File: %s", filename)
	return nil
}

func (m *Monitor) SetSensitiveFiles(filenames []string) error {
	log.Printf("[MOCK] SetSensitiveFiles: %v", filenames)
	return nil
}

func (m *Monitor) ClearSensitiveFiles() error {
	log.Printf("[MOCK] ClearSensitiveFiles")
	return nil
}

func (m *Monitor) SetGlobalPolicyMask(mask uint32) error {
	log.Printf("[MOCK] SetGlobalPolicyMask: %d", mask)
	return nil
}

func (m *Monitor) ClearFileAttributes() error {
	log.Printf("[MOCK] ClearFileAttributes")
	return nil
}

func (m *Monitor) SetFileAttribute(path string, attr uint32) error {
	log.Printf("[MOCK] SetFileAttribute: %s -> %d", path, attr)
	return nil
}

func (m *Monitor) AddTargetCgroup(cgroupId uint64) error {
	log.Printf("[MOCK] AddTargetCgroup: %d", cgroupId)
	return nil
}

func (m *Monitor) ClearTargetCgroups() error {
	log.Printf("[MOCK] ClearTargetCgroups")
	return nil
}

func (m *Monitor) Start(ctx context.Context) {
	log.Println("[MOCK] eBPF Monitor started (Simulation Mode)")
	<-ctx.Done()
}
