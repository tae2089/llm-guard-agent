# Gemini CLI Project Rules: llm-guard-agent

## 하네스: LLM Runtime Security Team

**목표:** eBPF, Envoy, OpenTelemetry를 결합한 LLM 에이전트 런타임 보안 인프라 구축 및 관리.

**트리거:** 보안 인프라 구축, 컴포넌트(eBPF, Envoy, OTel) 수정, 또는 보안 정책 변경 요청 시 `sec-infra-orchestrator` 스킬을 사용하라.

**변경 이력:**
| 날짜 | 변경 내용 | 대상 | 사유 |
|---|---|---|---|
| 2026-04-26 | 초기 하네스 구성 | 전체 | 프로젝트 시작 |
| 2026-04-26 | E2E(Docker & K8s) 테스트 강화 | QA/Orchestrator | 런타임 보안 검증 자동화 |

---
*이 프로젝트는 TDD 및 Tidy First 원칙을 준수합니다. 모든 변경은 구조적 변경과 행동적 변경을 분리하여 진행하세요.*
