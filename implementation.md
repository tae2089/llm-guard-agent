# Implementation Details

## Project: llm-guard-agent
LLM 에이전트 런타임 보안 인프라.

## Harness Architecture: Fan-out/Fan-in
- **Orchestrator**: `sec-infra-orchestrator`
- **Team**: 
  - `@sec-architect` (Pro): Design & Context Propagation
  - `@ebpf-coder` (Flash): Kernel Monitoring (eBPF)
  - `@envoy-operator` (Flash): Egress Control (Envoy)
  - `@otel-instrumentor` (Flash): Tracing (OTel)
  - `@qa-inspector` (Flash): Integration Testing

## eBPF Module Design
- **Map: `tid_trace_map`**
    - Type: `BPF_MAP_TYPE_HASH`
    - Key: `u32` (Thread ID)
    - Value: `u8[16]` (Trace ID)
    - Purpose: Synchronize OTel context from user-space to kernel-space.
- **Programs & Hooks**
    - `tracepoint/syscalls/sys_enter_execve`: Captured for auditing process execution.
    - `tracepoint/syscalls/sys_enter_connect`: Captured for auditing network egress.
- **Event Structure**
    ```c
    struct event {
        u32 pid;
        u32 tid;
        u8 trace_id[16];
        u8 comm[16];
        u8 data[64]; // Filename or IP/Port
    };
    ```

## Trace Context Inheritance Design (eBPF)
- **Concept**: Automatically propagate Trace ID from parent process/thread to children during `fork()`.
- **eBPF Hooks**:
    - `tracepoint/sched/sched_process_fork`:
        - Triggered when a new process/thread is created.
        - Logic: `TraceID parent = tid_trace_map.lookup(parent_tid)`. If exists, `tid_trace_map.update(child_tid, parent)`.
    - `tracepoint/sched/sched_process_exit`:
        - Triggered when a process/thread terminates.
        - Logic: `tid_trace_map.delete(current_tid)` to prevent map leaks.
- **Benefits**: Correlates sub-processes (e.g., `os/exec` commands) with the root LLM request.

## Dynamic Policy Management (CRD) Design
- **CRD Definition**: `LlmGuardPolicy` (`security.local/v1alpha1`).
- **Fields**:
    - `spec.egressWhitelist`: List of allowed domains.
    - `spec.sensitiveFiles`: List of sensitive file paths.
- **Mechanism**:
    - **Go Watcher (`pkg/policy/`)**: Uses K8s `dynamic` client to watch `LlmGuardPolicy` resources in real-time.
    - **eBPF Sync**: When a policy changes, calls `monitor.AddSensitiveFile` / `RemoveSensitiveFile` directly.
    - **Envoy Sync (RTDS)**: Writes routes to a shared file (e.g., `/etc/envoy/routes.yaml`). Envoy is configured with RTDS (Route Discovery Service) to watch this file using `inotify`. Routes are updated instantly without dropping connections.
- **Concept**: Monitor `openat` syscalls to detect access to sensitive files and correlate with Trace ID.
- **eBPF Hooks**:
    - `tracepoint/syscalls/sys_enter_openat`:
        - Captures the filename and flags when a file is opened.
        - Checks the filename against a prefix-based or exact-match sensitivity list.
- **Sensitive List**:
    - Default prefixes: `/etc/`, `/root/`, `.env`, `config.yaml`.
- **Data Correlation**:
    - Merges `trace_id` (from `tid_trace_map`) with the file access event for deep forensic analysis.

## Envoy Egress Control Design (manifests/envoy/)
- **Architecture**: Transparent or Explicit Forward Proxy for Agent egress traffic.
- **Whitelist Policy**:
    - Allowed Domains: `api.openai.com`, `api.anthropic.com`.
    - Default Action: `403 Forbidden` for any non-whitelisted domain.
- **Observability Integration**:
    - **Trace Context Extraction**: Extract W3C `traceparent` header from incoming requests.
    - **Access Logging**: JSON format including `trace_id` mapped from `%REQ(TRACEPARENT)%`.
    - **Upstream TLS**: Enable TLS for communication with real LLM APIs.
- **E2E Testing Variant**:
    - `tests/e2e/envoy-e2e.yaml`: Modified to route to local mock servers without TLS.
    - Features: Extracts Trace ID from TID-keyed map during syscall entry to correlate kernel events with application traces.
- **monitor.go**:
    - Loader: Uses `cilium/ebpf` to load BPF bytecode and attach to tracepoints.
    - Bridge: Provides `UpdateTraceMap` for OTel instrumentor to sync TID and Trace ID.
    - Handler: Asynchronously reads from Ring Buffer and processes audit events.
