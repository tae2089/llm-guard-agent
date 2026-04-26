//go:build linux
// +build linux

package ebpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go tool bpf2go -type event bpf tracer.c -- -I. -I./headers -I./headers/bpf

const (
	EventTypeConnect       uint32 = 2
	EventTypeOpenat        uint32 = 3
	EventTypeExecveBlocked uint32 = 4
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
	objs       bpfObjects
	links      []link.Link
	ringReader *ringbuf.Reader
}

func NewMonitor() (*Monitor, error) {
	// Allow the current process to lock memory for eBPF resources.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock limit: %w", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("failed to load bpf objects: %w", err)
	}

	// Attach Tracepoints
	tpConnect, err := link.Tracepoint("syscalls", "sys_enter_connect", objs.TraceSysEnterConnect, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to attach connect tracepoint: %w", err)
	}

	tpOpenat, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.TraceSysEnterOpenat, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to attach openat tracepoint: %w", err)
	}

	tpFork, err := link.Tracepoint("sched", "sched_process_fork", objs.TraceSchedProcessFork, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to attach fork tracepoint: %w", err)
	}

	tpExit, err := link.Tracepoint("sched", "sched_process_exit", objs.TraceSchedProcessExit, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to attach exit tracepoint: %w", err)
	}

	// Attach LSM hook for Enforcement (KubeArmor-style)
	lsmBprm, err := link.AttachLSM(link.LSMOptions{
		Program: objs.LsmBprmCheckSecurity,
	})
	if err != nil {
		// Log error but continue if LSM is not supported by kernel
		log.Printf("[WARN] Failed to attach LSM hook (bprm_check_security): %v. Enforcement might not work.", err)
	}

	// Attach Transparent Proxy hook (Cilium-style)
	cgroupPath := "/sys/fs/cgroup"
	cgroupProxy, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet4Connect,
		Program: objs.EnforceTransparentProxy,
	})
	if err != nil {
		log.Printf("[WARN] Failed to attach Transparent Proxy cgroup hook on %s: %v", cgroupPath, err)
	} else {
		log.Printf("[INFO] Transparent Proxy (cgroup/connect4) attached to %s", cgroupPath)
	}

	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return nil, fmt.Errorf("failed to create ringbuf reader: %w", err)
	}

	links := []link.Link{tpConnect, tpOpenat, tpFork, tpExit}
	if lsmBprm != nil {
		links = append(links, lsmBprm)
	}
	if cgroupProxy != nil {
		links = append(links, cgroupProxy)
	}

	return &Monitor{
		objs:       objs,
		links:      links,
		ringReader: reader,
	}, nil
}

func (m *Monitor) Close() {
	for _, l := range m.links {
		if l != nil {
			l.Close()
		}
	}
	m.ringReader.Close()
	m.objs.Close()
}

func (m *Monitor) UpdateTraceMap(tid uint32, traceID [16]byte) error {
	return m.objs.TidTraceMap.Update(tid, traceID, ebpf.UpdateAny)
}

func (m *Monitor) RemoveTraceMap(tid uint32) error {
	return m.objs.TidTraceMap.Delete(tid)
}

func (m *Monitor) AddSensitiveFile(filename string) error {
	var key [256]byte
	copy(key[:], filename)
	status := uint32(1)
	return m.objs.SensitiveFilesMap.Update(key, status, ebpf.UpdateAny)
}

func (m *Monitor) RemoveSensitiveFile(filename string) error {
	var key [256]byte
	copy(key[:], filename)
	return m.objs.SensitiveFilesMap.Delete(key)
}

func (m *Monitor) ClearSensitiveFiles() error {
	var key [256]byte
	var val uint32
	var keysToDelete [][256]byte

	iter := m.objs.SensitiveFilesMap.Iterate()
	for iter.Next(&key, &val) {
		keysToDelete = append(keysToDelete, key)
	}
	if err := iter.Err(); err != nil {
		return err
	}
	for _, k := range keysToDelete {
		_ = m.objs.SensitiveFilesMap.Delete(k)
	}
	return nil
}

func (m *Monitor) SetSensitiveFiles(filenames []string) error {
	if err := m.ClearSensitiveFiles(); err != nil {
		log.Printf("Failed to clear sensitive files map: %v", err)
	}
	for _, f := range filenames {
		if err := m.AddSensitiveFile(f); err != nil {
			return err
		}
	}
	return nil
}

// SetGlobalPolicyMask sets the global bitmask for blocking files.
func (m *Monitor) SetGlobalPolicyMask(mask uint32) error {
	key := uint32(0)
	return m.objs.PolicyConfigMap.Update(key, mask, ebpf.UpdateAny)
}

func (m *Monitor) ClearFileAttributes() error {
	var key [256]byte
	var val uint32
	var keysToDelete [][256]byte

	iter := m.objs.FileAttributesMap.Iterate()
	for iter.Next(&key, &val) {
		keysToDelete = append(keysToDelete, key)
	}
	if err := iter.Err(); err != nil {
		return err
	}
	for _, k := range keysToDelete {
		_ = m.objs.FileAttributesMap.Delete(k)
	}
	return nil
}

// SetFileAttribute sets the security attribute bitmask for a specific file path.
func (m *Monitor) SetFileAttribute(path string, attr uint32) error {
	var key [256]byte
	copy(key[:], path)
	return m.objs.FileAttributesMap.Update(key, attr, ebpf.UpdateAny)
}

func (m *Monitor) AddTargetCgroup(cgroupId uint64) error {
	status := uint32(1)
	return m.objs.TargetCgroupsMap.Update(cgroupId, status, ebpf.UpdateAny)
}

func (m *Monitor) RemoveTargetCgroup(cgroupId uint64) error {
	return m.objs.TargetCgroupsMap.Delete(cgroupId)
}

func (m *Monitor) ClearTargetCgroups() error {
	var key uint64
	var val uint32
	var keysToDelete []uint64

	iter := m.objs.TargetCgroupsMap.Iterate()
	for iter.Next(&key, &val) {
		keysToDelete = append(keysToDelete, key)
	}
	if err := iter.Err(); err != nil {
		return err
	}
	for _, k := range keysToDelete {
		_ = m.objs.TargetCgroupsMap.Delete(k)
	}
	return nil
}

func (m *Monitor) Start(ctx context.Context) {
	log.Println("Starting eBPF monitor with LSM Bitmask Enforcement...")

	// Ensure the context cancellation goroutine doesn't leak if Start returns early
	done := make(chan struct{})
	defer close(done)

	// Handle context cancellation to unblock ringbuf Read
	go func() {
		select {
		case <-ctx.Done():
			m.ringReader.Close()
		case <-done:
			// Start() returned, exit goroutine to prevent leak
		}
	}()

	for {
		record, err := m.ringReader.Read()
		if err != nil {
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("failed to read from ringbuf: %v", err)

			// Prevent 100% CPU spin loop on persistent errors, yield and wait briefly
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}

		if len(record.RawSample) < int(unsafe.Sizeof(Event{})) {
			log.Printf("ringbuf record too small: %d", len(record.RawSample))
			continue
		}

		var event Event
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.NativeEndian, &event); err != nil {
			log.Printf("failed to parse ringbuf event: %v", err)
			continue
		}
		m.handleEvent(&event)
	}
}

func (m *Monitor) handleEvent(e *Event) {
	comm := strings.TrimRight(string(e.Comm[:]), "\x00")
	traceIDHex := hex.EncodeToString(e.TraceID[:])

	switch e.Type {
	case EventTypeConnect: // connect
		port := (uint16(e.Data[2]) << 8) | uint16(e.Data[3])
		ip := net.IP(e.Data[4:8])
		if traceIDHex != "00000000000000000000000000000000" {
			log.Printf("[AUDIT] CONNECT | PID: %d | TID: %d | TraceID: %s | Comm: %s | Remote: %s:%d",
				e.Pid, e.Tid, traceIDHex, comm, ip, port)
		}
	case EventTypeOpenat: // openat (sensitive)
		filename := strings.TrimRight(string(e.Data[:]), "\x00")
		if traceIDHex != "00000000000000000000000000000000" {
			log.Printf("[AUDIT] OPENAT (SENSITIVE) | PID: %d | TID: %d | TraceID: %s | Comm: %s | File: %s",
				e.Pid, e.Tid, traceIDHex, comm, filename)
		}
	case EventTypeExecveBlocked: // execve_blocked (LSM Enforcement)
		filename := strings.TrimRight(string(e.Data[:]), "\x00")
		log.Printf("[AUDIT] EXECVE BLOCKED (LSM BITMASK POLICY) | PID: %d | TID: %d | TraceID: %s | Comm: %s | File: %s",
			e.Pid, e.Tid, traceIDHex, comm, filename)
	}
}
