# 🛡️ llm-guard-agent
**Next-Generation Kubernetes-Native LLM Runtime Security Agent**

`llm-guard-agent`는 프롬프트 인젝션(Prompt Injection) 등 LLM 특유의 보안 위협으로부터 애플리케이션 런타임을 보호하기 위한 강력한 보안 프레임워크입니다. **eBPF LSM**, **Envoy L7 Proxy**, **OpenTelemetry**를 결합하여, 애플리케이션 코드 수정 없이 커널 및 네트워크 레벨에서 완벽한 가시성과 통제권을 제공합니다.

---

## 🚀 핵심 기능 (Key Features)

### 1. eBPF LSM 기반 커널 보안 강제 (Enforcement)
*   **KubeArmor-style Blocking**: 리눅스 커널의 LSM(Linux Security Module) 훅을 사용하여 비인가 프로세스(`/bin/sh`, `curl` 등)의 실행을 시도 즉시 `-EPERM`으로 차단합니다.
*   **Ancestry Tracking**: 호스트 OS의 다른 프로세스에 영향을 주지 않기 위해, `BPF_CORE_READ`를 통한 족보(Ancestry) 추적 기술로 오직 감시 대상 컨테이너의 행위만 정밀 타격합니다.

### 2. Envoy L7 동적 Egress 필터링
*   **Zero-Trust Network**: LLM 에이전트가 허가되지 않은 외부 도메인(`attacker.com`)으로 데이터를 유출하려 할 때 파드 내부에서 즉각 차단(403 Forbidden)합니다.
*   **RTDS (Route Discovery Service)**: 쿠버네티스 CRD 정책 변경 시 에이전트나 엔보이 재시작 없이 실시간으로 라우팅 정책을 핫 리로드(Hot-reload)합니다.

### 3. OTel 기반 통합 위협 추적 (Kill-chain Audit)
*   **Trace Context Correlation**: 네트워크 레벨의 차단과 커널 레벨의 실행 시도를 **하나의 고유한 TraceID**로 묶어서 기록합니다.
*   **Deep Visibility**: 해커의 공격이 어느 시점에 네트워크 화이트리스트를 뚫으려 했고, 언제 시스템 쉘 탈취를 시도했는지에 대한 전체 맥락(Kill-chain)을 시각화합니다.

---

## 🏗️ 시스템 아키텍처 (Architecture)

```mermaid
graph TD
    subgraph "Kubernetes Pod"
        LLM[🤖 LLM Application] -->|HTTP Proxy| Envoy[🛡️ Envoy Sidecar]
        LLM -->|System Calls| Kernel[🛑 Linux Kernel + eBPF LSM]
    end

    CRD[📄 LlmGuardPolicy] --> API[K8s API Server]
    API -->|Watch| Agent[🔄 Security Agent]
    
    Agent -->|Update Maps| Kernel
    Agent -->|Write RTDS| Envoy
    
    Envoy -->|Logs + TraceID| OTel[📊 OTel Collector]
    Kernel -->|Audit + TraceID| OTel
```

---

## 🛠️ 시작하기 (Quick Start)

### 요구 사항
*   Linux Kernel 5.8+ (LSM BPF 지원 필요)
*   Kubernetes 1.29+
*   `kind` 또는 `cloud provider` 클러스터

### 배포
```bash
# 1. CRD 정의 적용
kubectl apply -f manifests/k8s/crd.yaml

# 2. 보안 에이전트 및 인프라 배포
kubectl apply -f tests/e2e/k8s/
```

### 보안 정책 적용 예시
```yaml
apiVersion: security.local/v1alpha1
kind: LlmGuardPolicy
metadata:
  name: default-policy
spec:
  egressWhitelist:
    - domain: api.openai.com
      cluster: openai_service
  sensitiveFiles:
    - /etc/passwd
    - .env
  processExecution:
    action: Block
    matchPaths:
      - path: /bin/sh
      - path: /usr/bin/curl
```

---

## 🛡️ 방어 시나리오 (Defense Scenarios)

1.  **데이터 탈취 차단**: 인젝션 공격으로 LLM이 공격자의 서버로 데이터를 전송하려 하면 Envoy가 이를 403으로 차단합니다.
2.  **원격 코드 실행(RCE) 차단**: 공격자가 취약점을 이용해 쉘을 띄우려 하면 eBPF LSM이 시스템 콜 단계에서 프로세스를 사살합니다.
3.  **민감 파일 접근 감사**: `.env` 파일 등에 접근하는 모든 행위는 TraceID와 함께 오딧 로그로 남습니다.

---

## 🧪 개발 및 빌드 (Development)

본 프로젝트는 **TDD(Test-Driven Development)** 및 **Tidy First** 원칙을 엄격히 준수합니다.

*   **네이티브 리눅스 검증**: Mac/Windows 환경에서도 `Lima VM`을 통해 리눅스 네이티브 빌드 및 eBPF 컴파일을 검증합니다.
    ```bash
    ./tests/lima_build_check.sh
    ```
*   **E2E 통합 테스트**:
    ```bash
    ./tests/e2e/run_k8s_tests.sh
    ```

---

## 📄 라이선스
Dual MIT/GPL (eBPF Kernel Compatibility)
