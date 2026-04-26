#!/bin/bash
set -e

CLUSTER_NAME="llm-guard-e2e"

echo "Starting Kubernetes Exec Block Test..."

# 0. Cleanup existing agent to prevent eBPF LSM from blocking the Docker build itself
echo "Cleaning up existing agent to release eBPF hooks..."
kubectl delete daemonset agent --ignore-not-found=true
# Wait for pods to fully terminate and eBPF programs to unload
sleep 5

# 1. Build and load the agent
echo "Building new agent image..."
docker build -t agent:e2e -f tests/e2e/Dockerfile.agent .
kind load docker-image agent:e2e --name "$CLUSTER_NAME"

# 2. Deploy the agent
echo "Deploying agent..."
kubectl apply -f tests/e2e/k8s/agent.yaml
kubectl rollout status daemonset/agent --timeout=60s

# 3. Apply the CRD Policy with processExecution
cat <<EOF | kubectl apply -f -
apiVersion: security.local/v1alpha1
kind: LlmGuardPolicy
metadata:
  name: default-policy
spec:
  egressWhitelist:
    - domain: api.openai.com
      cluster: openai_service
  sensitiveFiles:
    - .env
  processExecution:
    action: Block
    matchPaths:
      - path: /bin/sh
EOF

sleep 5

# 4. Check Agent Logs for the Blocked Execution
echo "Checking Agent logs for Exec Block..."
kubectl logs -l app=agent --tail=100 | grep -i "sh"

echo "Test complete."
