# plan.md — llm-guard-agent 개선 계획

TDD 원칙 준수: Red → Green → Refactor.
각 항목: 테스트 먼저 작성 → 통과하는 최소 코드 구현.

> 최종 업데이트: 2026-04-26 (3차 코드 리뷰 반영)
> Go 1.26.0 ✅ | cilium/ebpf v0.21.0 ✅ | otel v1.43.0 ✅ | client-go v0.36.0 ✅

---

## 완료된 항목 (참고용)

| 항목 | 커밋 내용 |
|---|---|
| CRD object 파싱 수정 | watcher.go domain/cluster 올바르게 추출 |
| Linux 컴파일 실패 | `//go:build !linux` 태그 + `t.Skip()` |
| YAML 인젝션 방어 | `sanitizeDomain()` 추가 |
| client-go v0.36.0 업그레이드 | go.mod 반영 |
| docker-compose version 필드 제거 | v2 표준 적용 |
| Envoy v1.37.2 (docker-compose, k8s) | EOL 버전 교체 |
| otel-collector:0.127.0 고정 (docker-compose) | latest 제거 |
| `binary.Read` 교체 | unsafe.Pointer cast 제거 |
| UpdateTraceMap 에러 로깅 | bridge.go 양쪽 수정 |
| monitor.Start() 에러 시 continue | 보안 감시 중단 방지 |
| goroutine 누수 fix | done 채널 패턴 |
| `WithTLSCredentials` 교체 | WithInsecure soft-deprecated |
| `semconv/v1.26.0` 업그레이드 | v1.17 → v1.26 |
| `PolicyMonitor` 인터페이스 | 구체 타입 의존 제거 |
| namespace/policyName 설정 가능 | Watcher 구조체 필드화 |
| polling → `SharedInformerFactory` | API server 부하 해소 |
| `ClearSensitiveFiles/ClearFileAttributes` | 스테일 eBPF 맵 방지 |
| `go tool bpf2go` | go run 방식 대체 |
| `EventType` 상수화 | magic number 제거 |
| `t.Skip()` + `//go:build !linux` | false green 방지 |
| `run()` 분리 + shutdown 타임아웃 | main.go 구조 개선 |
| http.Client shallow copy | DefaultClient 오염 방지 |
| SetFileAttribute/SetSensitiveFiles 에러 처리 | 정책 적용 실패 로깅 |

---

## P0: 치명적 버그

### [ ] 1. `watcher.go:112` — `log.Fatalf`가 defer 전부 건너뜀

**원인:** `log.Fatalf` = `log.Printf` + `os.Exit(1)`. `os.Exit`은 defer를 실행하지 않음.
- `defer monitor.Close()` 미실행 → eBPF 맵/프로그램 커널에 잔존
- OTel shutdown defer 미실행 → 마지막 trace 유실
- Kubernetes restart 시 매번 커널 자원 누수

**테스트:**
```go
// cmd/agent/main_test.go
func TestWatcherStartDoesNotCallOsExit(t *testing.T) {
    // WaitForCacheSync 실패 시 Start()가 return하지 os.Exit하지 않는지 검증
    // mock informer로 HasSynced = false 강제
}
```

**구현:** `pkg/policy/watcher.go:112`
```go
// Before
if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
    log.Fatalf("[WATCHER] FATAL: Timed out waiting for caches to sync...")
}

// After
if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
    log.Printf("[WATCHER] FATAL: Timed out waiting for caches to sync. Policy enforcement disabled.")
    return
}
```

**파일:** `pkg/policy/watcher.go`

---

## P1: 보안 / 정확성

### [ ] 2. `watcher.go:100` — DeleteFunc에서 `ClearFileAttributes()` 누락

**원인:** 정책 CRD 삭제 시 `file_attributes_map`이 정리되지 않음.
삭제된 `processExecution` 규칙(예: `/bin/sh` 차단)이 eBPF 맵에 잔존 → 정책 없어도 계속 차단됨.

**테스트:**
```go
// pkg/policy/watcher_test.go
func TestDeleteFuncClearsFileAttributes(t *testing.T) {
    mock := &mockPolicyMonitor{}
    w := &Watcher{monitor: mock, ...}
    
    // DeleteFunc 핸들러 직접 호출
    obj := &unstructured.Unstructured{}
    obj.SetNamespace("default")
    obj.SetName("default-policy")
    
    // ClearFileAttributes 호출 여부 검증
    if !mock.clearFileAttributesCalled {
        t.Error("ClearFileAttributes must be called on policy deletion")
    }
}
```

**구현:** `pkg/policy/watcher.go:100`
```go
DeleteFunc: func(obj interface{}) {
    unstruct, ok := obj.(*unstructured.Unstructured)
    if ok && unstruct.GetNamespace() == w.namespace && unstruct.GetName() == w.policyName {
        if err := w.monitor.ClearFileAttributes(); err != nil {  // 추가
            log.Printf("[WATCHER] DeleteFunc: ClearFileAttributes failed: %v", err)
        }
        if err := w.monitor.SetSensitiveFiles(nil); err != nil {
            log.Printf("[WATCHER] DeleteFunc: SetSensitiveFiles failed: %v", err)
        }
        if err := w.monitor.SetGlobalPolicyMask(0); err != nil {
            log.Printf("[WATCHER] DeleteFunc: SetGlobalPolicyMask failed: %v", err)
        }
        w.writeEnvoyRoutes(nil)
    }
},
```

**파일:** `pkg/policy/watcher.go`

---

### [ ] 3. `manifests/envoy/envoy.yaml:4` — Admin 인터페이스 `0.0.0.0` 노출

**원인:** E2E(`envoy-e2e.yaml`), K8s(`k8s/envoy.yaml`)는 `127.0.0.1`로 수정됐으나 프로덕션 static 파일만 미수정.
Envoy admin API(config dump, 동적 변경)가 모든 인터페이스에 노출됨.

**테스트:**
```bash
grep "address" manifests/envoy/envoy.yaml | grep "0.0.0.0" && echo "FAIL" || echo "PASS"
```

**구현:** `manifests/envoy/envoy.yaml:4`
```yaml
# Before
address: 0.0.0.0

# After
address: 127.0.0.1
```

**파일:** `manifests/envoy/envoy.yaml`

---

### [ ] 4. `Dockerfile.agent` — 이미지 버전 미고정 + libbpf master 브랜치

**원인:**
- `FROM golang:alpine` — 버전 없음, CVE 노출 (CVE-2025-61727 등)
- `FROM alpine:latest` — 런타임 nondeterministic
- `libbpf/master/src/` — upstream 변경 시 빌드 즉시 파괴 (supply chain)

**테스트:**
```bash
docker build -t agent:test -f tests/e2e/Dockerfile.agent . # 고정 버전으로 성공
docker inspect agent:test | grep -q "golang:1.26.2" && echo "PASS"
```

**구현:**
```dockerfile
# Before
FROM golang:alpine as builder
...
FROM alpine:latest

# After
FROM golang:1.26.2-alpine3.21 AS builder
ARG LIBBPF_VERSION=v1.5.0
RUN curl -sL https://raw.githubusercontent.com/libbpf/libbpf/${LIBBPF_VERSION}/src/bpf_helpers.h > ...
...
FROM gcr.io/distroless/static-debian12:nonroot
```

**파일:** `tests/e2e/Dockerfile.agent`

---

### [ ] 5. `tests/e2e/k8s/agent.yaml` — `privileged: true` + resource limits 없음

**원인:**
- `privileged: true` — 전체 커널 권한. Linux 5.8+에서 `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`으로 충분.
- resource limits 없음 — DaemonSet이 노드 자원 무제한 소비 가능.

**테스트:** Pod Security Standards 검증 후 agent 기동 확인.

**구현:**
```yaml
securityContext:
  privileged: false
  capabilities:
    add: [SYS_ADMIN, BPF, PERFMON]
    drop: [ALL]
  readOnlyRootFilesystem: true
resources:
  requests:
    memory: "64Mi"
    cpu: "100m"
  limits:
    memory: "256Mi"
    cpu: "500m"
```

**파일:** `tests/e2e/k8s/agent.yaml`

---

## P2: 코드 품질 / 정확성

### [ ] 6. `watcher.go:264` — routes 파일 권한 `0644` → `0600`

**원인:** 보안 정책 파일이 0644 = 다른 사용자 읽기 가능. 3차례 리뷰에서 지적됐으나 미수정.

**테스트:**
```go
// pkg/policy/watcher_test.go
func TestWriteEnvoyRoutesFilePermission(t *testing.T) {
    w := &Watcher{routePath: t.TempDir() + "/routes/routes.yaml"}
    w.writeEnvoyRoutes(nil)
    info, _ := os.Stat(w.routePath)
    if info.Mode().Perm() != 0600 {
        t.Errorf("expected 0600, got %v", info.Mode().Perm())
    }
}
```

**구현:** `pkg/policy/watcher.go:264`
```go
// Before
if err := os.WriteFile(tmpPath, []byte(content), 0644); err != nil {

// After
if err := os.WriteFile(tmpPath, []byte(content), 0600); err != nil {
```

**파일:** `pkg/policy/watcher.go`

---

### [ ] 7. `monitor_test.go:66` — `TestTraceInheritance` 상속 로직 미검증

**원인:** 현재 테스트는 `UpdateTraceMap`으로 직접 childTid 삽입 후 검증. `SimulateFork` 미호출 → fork 상속 로직 전혀 테스트 안 됨.

```go
// 현재: 상속 미검증
monitor.UpdateTraceMap(childTid, traceID)  // 직접 설정
if childTraceID, ok := monitor.GetTraceMap(childTid); ...  // 당연히 통과
```

**테스트:**
```go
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
    monitor.SimulateFork(parentTid, childTid)  // 상속 트리거

    if childTraceID, ok := monitor.GetTraceMap(childTid); !ok || childTraceID != traceID {
        t.Errorf("TraceID not inherited: expected %v, got %v", traceID, childTraceID)
    }
}
```

**구현:** `monitor_mock.go`에 `SimulateFork` 재추가:
```go
func (m *Monitor) SimulateFork(parentTid, childTid uint32) {
    if traceID, ok := m.traceMap[parentTid]; ok {
        m.traceMap[childTid] = traceID
    }
}
```

**파일:** `pkg/ebpf/monitor_test.go`, `pkg/ebpf/monitor_mock.go`

---

### [ ] 8. `tests/e2e/run_tests.sh`, `run_k8s_tests.sh` — `docker-compose` v1 명령 + sleep

**원인:** `docker-compose` (v1 CLI) deprecated. 현재 표준 `docker compose` (v2). `sleep N` 기반 타이밍 flaky.

**테스트:**
```bash
docker compose version | grep "v2" && echo "PASS"
```

**구현:**
```bash
# Before
docker-compose -f ... up -d --build
sleep 10

# After
docker compose -f ... up -d --build --wait
```

```bash
# Before
sleep 5
kubectl rollout status daemonset/agent --timeout=60s

# After (sleep 제거)
kubectl rollout status daemonset/agent --timeout=120s
```

**파일:** `tests/e2e/run_tests.sh`, `tests/e2e/run_k8s_tests.sh`, `tests/e2e/test_exec_block.sh`, `tests/e2e/test_advanced_scenarios.sh`

---

### [ ] 9. `test_exec_block.sh:46` — assert 너무 광범위

**원인:** `grep -i "sh"` 는 bash, push, shell 등 무관한 모든 로그 매칭. 실제 차단 검증 안 됨.

**테스트:**
```bash
# After 실행 후 exit code 1이어야 하면 FAIL
bash tests/e2e/test_exec_block.sh; echo "Exit: $?"
```

**구현:** `tests/e2e/test_exec_block.sh:44`
```bash
# Before
kubectl logs -l app=agent --tail=100 | grep -i "sh"

# After
if ! kubectl logs -l app=agent --tail=100 | grep -q "EXECVE BLOCKED"; then
    echo "FAIL: /bin/sh execution was not blocked by LSM"
    exit 1
fi
echo "PASS: /bin/sh execution blocked by LSM"
```

**파일:** `tests/e2e/test_exec_block.sh`

---

### [ ] 10. `k8s/envoy.yaml:102`, `k8s/otel-collector.yaml:37` — 이미지 버전 미고정

**원인:**
- `busybox:latest` — initContainer, nondeterministic
- `otel/opentelemetry-collector:latest` — docker-compose는 0.127.0 고정됐으나 K8s 매니페스트는 미수정

**테스트:**
```bash
grep "latest" tests/e2e/k8s/*.yaml && echo "FAIL" || echo "PASS"
```

**구현:**
```yaml
# k8s/envoy.yaml
image: busybox:1.36.1

# k8s/otel-collector.yaml
image: otel/opentelemetry-collector:0.127.0
```

**파일:** `tests/e2e/k8s/envoy.yaml`, `tests/e2e/k8s/otel-collector.yaml`

---

### [ ] 11. `otel-config.yaml`, `k8s/otel-collector.yaml` — `logging` exporter deprecated

**원인:** OTel Collector 0.104+ 에서 `logging` exporter → `debug` exporter로 교체. 현재 버전 경고 발생, 향후 제거 예정.

**테스트:**
```bash
grep "logging:" tests/e2e/otel-config.yaml tests/e2e/k8s/otel-collector.yaml && echo "FAIL" || echo "PASS"
```

**구현:**
```yaml
# Before
exporters:
  logging:
    loglevel: debug

# After
exporters:
  debug:
    verbosity: detailed
```

**파일:** `tests/e2e/otel-config.yaml`, `tests/e2e/k8s/otel-collector.yaml`

---

### [ ] 12. `k8s/otel-collector.yaml`, `k8s/mock-openai.yaml` — resource limits 없음

**원인:** agent.yaml은 plan에서 다루나 otel-collector, mock-openai는 미적용.

**구현:**
```yaml
# otel-collector
resources:
  requests:
    memory: "128Mi"
    cpu: "100m"
  limits:
    memory: "512Mi"
    cpu: "500m"

# mock-openai
resources:
  requests:
    memory: "32Mi"
    cpu: "50m"
  limits:
    memory: "128Mi"
    cpu: "200m"
```

**파일:** `tests/e2e/k8s/otel-collector.yaml`, `tests/e2e/k8s/mock-openai.yaml`

---

## P3: 낮은 우선순위

### [ ] 13. `main.go:65` — namespace/policyName 하드코딩

**원인:** `Watcher` 구조체는 이미 설정 가능하나 `main.go`에서 리터럴 사용.

**구현:**
```go
// Before
policy.NewWatcher(monitor, "/etc/envoy/routes/routes.yaml", "default", "default-policy")

// After
ns := getEnvOrDefault("POLICY_NAMESPACE", "default")
policyName := getEnvOrDefault("POLICY_NAME", "default-policy")
routePath := getEnvOrDefault("ENVOY_ROUTES_PATH", "/etc/envoy/routes/routes.yaml")
policy.NewWatcher(monitor, routePath, ns, policyName)
```

**파일:** `cmd/agent/main.go`

---

### [ ] 14. `watcher.go:48` — `os.Getenv("HOME")` → `homedir.HomeDir()`

**원인:** `HOME` 미설정 시 `"/.kube/config"` — 잘못된 경로.

**구현:**
```go
import "k8s.io/client-go/util/homedir"

// Before
kubeconfig = os.Getenv("HOME") + "/.kube/config"

// After
if home := homedir.HomeDir(); home != "" {
    kubeconfig = filepath.Join(home, ".kube", "config")
}
```

**파일:** `pkg/policy/watcher.go`

---

### [ ] 15. `monitor.go:148` — ClearSensitiveFiles delete 에러 `_` 무시

**구현:**
```go
// Before
_ = m.objs.SensitiveFilesMap.Delete(k)

// After
if err := m.objs.SensitiveFilesMap.Delete(k); err != nil {
    log.Printf("[EBPF] SensitiveFilesMap.Delete failed: %v", err)
}
```
`ClearFileAttributes`도 동일 패턴 적용.

**파일:** `pkg/ebpf/monitor.go`

---

### [ ] 16. `manifests/envoy/envoy.yaml` — `watched_directory` 누락

**원인:** E2E/K8s 버전은 `watched_directory` 있음. 프로덕션 static 파일만 없음.

**구현:**
```yaml
path_config_source:
  path: /etc/envoy/routes/routes.yaml
  watched_directory:
    path: /etc/envoy/routes
```

**파일:** `manifests/envoy/envoy.yaml`

---

### [ ] 17. `k8s/envoy.yaml` — hostPath DaemonSet 멀티노드 정책 불일치

**원인:** agent(DaemonSet)와 envoy(Deployment)가 동일 hostPath 공유. 멀티노드 클러스터에서 노드마다 다른 routes.yaml → 노드별 정책 불일치.

**구현:** EmptyDir 또는 ConfigMap RTDS 방식으로 전환 검토. 단기: 주석으로 단일 노드 클러스터 제약 명시.

**파일:** `tests/e2e/k8s/envoy.yaml`, `tests/e2e/k8s/agent.yaml`

---

### [ ] 18. `lima_build_check.sh:17` — `.git` 포함 전체 디렉토리 sync

**구현:**
```bash
# Before
limactl copy -r . $LIMA_VM:/tmp/llm-guard-agent-build

# After
rsync -av --exclude='.git' --exclude='_workspace' --exclude='*.log' \
    . $(limactl shell $LIMA_VM -- echo /tmp/llm-guard-agent-build)/
```

**파일:** `tests/lima_build_check.sh`

---

### [ ] 19. `.gemini/agents/*.md` — 존재하지 않는 Gemini 모델명

| 파일 | 현재 값 | 권장 |
|---|---|---|
| `sec-architect.md` | `gemini-3.1-pro-preview` | `gemini-2.5-pro` |
| `ebpf-coder.md` | `gemini-3-flash-preview` | `gemini-2.0-flash` |
| `qa-inspector.md` | `gemini-3-flash-preview` | `gemini-2.0-flash` |

**파일:** `.gemini/agents/sec-architect.md`, `.gemini/agents/ebpf-coder.md`, `.gemini/agents/qa-inspector.md`

---

### [ ] 20. `mock-upstream/main.go` — 서버 타임아웃 없음

**구현:**
```go
server := &http.Server{
    Addr:         ":8080",
    ReadTimeout:  5 * time.Second,
    WriteTimeout: 5 * time.Second,
    IdleTimeout:  30 * time.Second,
}
log.Fatal(server.ListenAndServe())
```

**파일:** `tests/e2e/mock-upstream/main.go`

---

## 완료 기준

- [ ] `GOOS=darwin go build ./...` 성공
- [ ] `GOOS=darwin go test ./...` 성공 (skip 허용, false green 없음)
- [ ] `GOOS=linux go build ./...` 성공
- [ ] `go vet ./...` 경고 없음
- [ ] `grep -r "log.Fatalf" pkg/ cmd/` → 0건
- [ ] `grep "0.0.0.0" manifests/envoy/envoy.yaml` → 0건
- [ ] `grep ":latest" tests/e2e/k8s/*.yaml` → 0건
- [ ] `grep "0644" pkg/policy/watcher.go` → 0건
- [ ] E2E 테스트 sleep 없이 실행, 실패 시 exit 1
