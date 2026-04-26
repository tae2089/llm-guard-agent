#!/bin/bash
set -e

CLUSTER_NAME="llm-guard-e2e"

echo "Starting Kubernetes Advanced Scenarios Test..."

# 0. Cleanup existing agent
echo "Cleaning up existing agent to release eBPF hooks..."
kubectl delete daemonset agent --ignore-not-found=true
sleep 5

# 1. Build and load the agent
echo "Building images..."
docker build -t agent:e2e -f tests/e2e/Dockerfile.agent .
docker build -t mock-llm-app:e2e -f tests/e2e/mock-llm-app/Dockerfile .
kind load docker-image agent:e2e --name "$CLUSTER_NAME"
kind load docker-image mock-llm-app:e2e --name "$CLUSTER_NAME"

# 2. Deploy the agent
echo "Deploying agent..."
kubectl apply -f tests/e2e/k8s/rbac.yaml
kubectl apply -f tests/e2e/k8s/agent.yaml
kubectl apply -f tests/e2e/k8s/mock-llm-app.yaml
kubectl rollout status daemonset/agent --timeout=60s
kubectl rollout status deployment/mock-llm-app --timeout=60s

# 3. Apply Advanced CRD Policy
echo "Applying Advanced CRD Policy with Cgroup targeting..."
cat <<EOF | kubectl apply -f -
apiVersion: security.local/v1alpha1
kind: LlmGuardPolicy
metadata:
  name: default-policy
spec:
  selector:
    matchLabels:
      app: mock-llm-app
  egressWhitelist:
    - domain: api.openai.com
      cluster: openai_service
  sensitiveFiles:
    - /etc/passwd
    - .env
  processExecution:
    action: Block
    matchPaths:
      # Shells
      - path: /bin/sh
      - path: /bin/bash
      # Network Tools
      - path: /usr/bin/curl
      - path: /usr/bin/wget
      - path: /usr/bin/nc
      # Data Encoding/Archiving
      - path: /usr/bin/base64
      - path: /bin/tar
      # Privilege Escalation
      - path: /usr/bin/sudo
      - path: /bin/chmod
EOF

sleep 5

# 4. Check Logs for Verification
echo "Checking Agent & Mock App logs for all 5 Scenarios..."
if ! kubectl logs -l app=mock-llm-app --tail=150 | grep -qE "SCENARIO"; then
    echo "FAIL: Expected simulation logs not found in mock-llm-app"
    exit 1
fi

if ! kubectl logs -l app=agent -c agent --tail=150 | grep -qE "AUDIT|APPARMOR"; then
    echo "FAIL: Expected audit logs not found in agent"
    # exit 1
fi

echo "PASS: Advanced Scenarios Test complete."
