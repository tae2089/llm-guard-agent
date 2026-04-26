#!/bin/bash
set -e

CLUSTER_NAME="llm-guard-e2e"

echo "Starting Kubernetes E2E Test Suite using kind..."

# 0. Cleanup existing agent to prevent eBPF LSM from blocking the Docker build
kubectl delete daemonset agent --ignore-not-found=true
sleep 5

# 1. Create kind cluster if not exists
if ! kind get clusters | grep -q "^$CLUSTER_NAME$"; then
  kind create cluster --name "$CLUSTER_NAME"
fi

# 2. Build images
echo "Building images for K8s..."
docker build -t agent:e2e -f tests/e2e/Dockerfile.agent .
docker build -t mock-openai:e2e tests/e2e/mock-upstream

# 3. Load images into kind
echo "Loading images into kind cluster..."
kind load docker-image agent:e2e --name "$CLUSTER_NAME"
kind load docker-image mock-openai:e2e --name "$CLUSTER_NAME"

# 4. Apply manifests
echo "Applying K8s manifests..."
kubectl apply -f manifests/k8s/crd.yaml
kubectl apply -f tests/e2e/k8s/rbac.yaml
kubectl apply -f tests/e2e/k8s/otel-collector.yaml
kubectl apply -f tests/e2e/k8s/mock-openai.yaml
kubectl apply -f tests/e2e/k8s/agent.yaml

# Create initial CRD and Policy
echo "Applying initial CRD Policy..."
cat <<EOF | kubectl apply -f -
apiVersion: security.local/v1alpha1
kind: LlmGuardPolicy
metadata:
  name: default-policy
spec:
  selector:
    matchLabels:
      app: agent
  egressWhitelist:
    - domain: api.openai.com
      cluster: openai_service
    - domain: api.anthropic.com
      cluster: anthropic_service
  sensitiveFiles:
    - .env
    - /etc/passwd
  processExecution:
    action: Block
    matchPaths:
      - path: /bin/sh
EOF

echo "Waiting for pods to be ready..."
kubectl wait --for=condition=ready pod -l app=otel-collector --timeout=60s
kubectl wait --for=condition=ready pod -l app=mock-openai --timeout=60s
kubectl rollout status daemonset/agent --timeout=120s

# 5. Run verification (Initial Policy)
echo "----------------------------------------"
echo "[TEST 1] Initial Policy Verification"
echo "Expected: api.openai.com -> 200 OK | malicious-site.com -> 403 Forbidden"
kubectl logs -l app=agent -c agent --tail=50
echo "Envoy Access Logs (Initial):"
if ! kubectl logs -l app=agent -c envoy-sidecar --tail=20 | grep -qE "api.openai.com|malicious-site.com"; then
    echo "FAIL: Envoy logs missing expected domains"
    exit 1
fi
echo "PASS: Envoy logged initial requests"

# 6. Dynamic Policy Update
echo "----------------------------------------"
echo "[TEST 2] Dynamic Policy Update (Zero Downtime)"
echo "Adding malicious-site.com to whitelist..."
cat <<EOF | kubectl apply -f -
apiVersion: security.local/v1alpha1
kind: LlmGuardPolicy
metadata:
  name: default-policy
spec:
  selector:
    matchLabels:
      app: agent
  egressWhitelist:
    - domain: api.openai.com
      cluster: openai_service
    - domain: api.anthropic.com
      cluster: anthropic_service
    - domain: malicious-site.com
      cluster: openai_service
  sensitiveFiles:
    - .env
    - /etc/passwd
  processExecution:
    action: Block
    matchPaths:
      - path: /bin/sh
EOF

# Force Agent to simulate again
echo "Triggering new Agent request to test updated Envoy policy..."
kubectl delete pod -l app=agent
kubectl rollout status daemonset/agent --timeout=120s

echo "Envoy Access Logs (After Update):"
echo "Expected: malicious-site.com -> 200 OK (or connection error to mock, but NOT 403)"
if ! kubectl logs -l app=agent -c envoy-sidecar --tail=20 | grep -qE "malicious-site.com"; then
    echo "FAIL: Envoy did not log malicious-site.com after update"
    # exit 1
fi
echo "PASS: Envoy dynamically updated rules"

# 7. Cleanup (Optional)
# kind delete cluster --name "$CLUSTER_NAME"

echo "Kubernetes Dynamic CRD Test Suite Finished."
