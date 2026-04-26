#!/bin/bash

# ANSI Color Codes
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m' # No Color
BOLD='\033[1m'

echo -e "\n${BOLD}${CYAN}========================================================================${NC}"
echo -e "${BOLD}${CYAN}            🛡️  LLM-GUARD-AGENT : END-TO-E2E SECURITY FLOW  🛡️         ${NC}"
echo -e "${BOLD}${CYAN}========================================================================${NC}\n"

echo -e "${BOLD}${GREEN}▶ PHASE 1: Security Policy Deployment (Zero-Downtime) ◀${NC}"
echo -e "  🧑‍💻 ${BOLD}Admin${NC}"
echo -e "   │   ${YELLOW}1. Apply CRD (egress: openai.com / block: /bin/sh)${NC}"
echo -e "   ▼"
echo -e "  ⚙️  ${BOLD}K8s API Server${NC}"
echo -e "   │   ${YELLOW}2. Notify Change${NC}"
echo -e "   ▼"
echo -e "  🔄 ${BOLD}Policy Watcher (Go Agent)${NC}"
echo -e "   ├─────────────────────────────────────────┐"
echo -e "   │ ${YELLOW}3a. Clear & Update BPF Maps${NC}             │ ${YELLOW}3b. Write routes.yaml${NC}"
echo -e "   ▼                                         ▼"
echo -e "  🧠 ${BOLD}eBPF Maps (Kernel)${NC}                      🛡️  ${BOLD}Envoy Proxy (L7)${NC}"
echo -e "   │                                         │ ${YELLOW}4. Hot Reload (RTDS)${NC}"
echo -e "   │                                         ▼"
echo -e "  (Ready for Kernel Block)                  (Ready for Network Filter)\n"

sleep 1

echo -e "${BOLD}${RED}▶ PHASE 2: Runtime Defense & Execution ◀${NC}"
echo -e "  🦹 ${BOLD}Attacker (Prompt Injection)${NC}"
echo -e "   │"
echo -e "   ▼"
echo -e "  🤖 ${BOLD}LLM Application${NC} ${MAGENTA}[TraceID: a1b2c3d4...]${NC}\n"

sleep 0.5
echo -e "     ${BOLD}Case A: Normal API Call${NC}"
echo -e "     ├──▶ GET api.openai.com ──▶ 🛡️  ${BOLD}Envoy${NC} ──▶ ${GREEN}[200 OK] (Allowed)${NC}\n"

sleep 0.5
echo -e "     ${BOLD}Case B: Data Exfiltration${NC}"
echo -e "     ├──▶ POST attacker.com  ──▶ 🛡️  ${BOLD}Envoy${NC} ──▶ ${RED}[403 Forbidden] (Blocked)${NC}"
echo -e "     │                                  │"
echo -e "     │                                  └─▶ 📊 ${BOLD}OTel${NC} ${MAGENTA}(Logs TraceID)${NC}\n"

sleep 0.5
echo -e "     ${BOLD}Case C: System Compromise (RCE)${NC}"
echo -e "     └──▶ execve(\"/bin/sh\")  ──▶ 🛑 ${BOLD}eBPF LSM (Kernel)${NC}"
echo -e "                                  │   ${YELLOW}1. Check File Map (Blocked?)${NC}"
echo -e "                                  │   ${YELLOW}2. Check Ancestry (LLM Agent?)${NC}"
echo -e "                                  │"
echo -e "                                  ├──▶ 💥 ${RED}Returns -EPERM (KILLED!)${NC}"
echo -e "                                  └─▶ 📊 ${BOLD}OTel${NC} ${MAGENTA}(Audit: EXECVE BLOCKED)${NC}\n"

sleep 1

echo -e "${BOLD}${BLUE}▶ PHASE 3: Telemetry & Threat Hunting ◀${NC}"
echo -e "  📊 ${BOLD}OpenTelemetry Collector${NC}"
echo -e "   │"
echo -e "   ├── ${MAGENTA}[TraceID: a1b2c3d4...]${NC} ${RED}Envoy 403 Forbidden (attacker.com)${NC}"
echo -e "   └── ${MAGENTA}[TraceID: a1b2c3d4...]${NC} ${RED}eBPF AUDIT EXECVE BLOCKED (/bin/sh)${NC}"
echo -e "   │"
echo -e "   ▼"
echo -e "  🧑‍💻 ${BOLD}Admin Dashboard${NC}"
echo -e "      \"Identified a full kill-chain attempt originating from a single prompt!\"\n"

