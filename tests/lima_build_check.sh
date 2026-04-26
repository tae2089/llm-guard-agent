#!/bin/bash
set -e

LIMA_VM="ebpf"

echo "[Lima Build Check] Starting native Linux build verification in Lima VM: $LIMA_VM..."

# 1. Check if Lima VM is running
if ! limactl list | grep -q "$LIMA_VM.*Running"; then
  echo "Error: Lima VM '$LIMA_VM' is not running. Please start it with 'limactl start $LIMA_VM'."
  exit 1
fi

# 2. Sync project to Lima VM
echo "[Lima Build Check] Syncing workspace to Lima..."
limactl shell $LIMA_VM bash -c "mkdir -p /tmp/llm-guard-agent-build"
limactl copy -r . $LIMA_VM:/tmp/llm-guard-agent-build

# 3. Run go generate & go build natively
echo "[Lima Build Check] Compiling eBPF and Go binaries..."
limactl shell $LIMA_VM bash -c "
  cd /tmp/llm-guard-agent-build &&
  go mod tidy &&
  go generate ./pkg/ebpf/... &&
  go build -o agent cmd/agent/main.go
"

echo "[Lima Build Check] Verification SUCCESS! The project builds natively on Linux."
exit 0
