package policy

import (
	"os"
	"strings"
	"testing"
)

func TestWriteEnvoyRoutesSanitizesDomain(t *testing.T) {
	malicious := `evil.com" 
  - name: injected`

	tmpDir := t.TempDir()
	w := &Watcher{routePath: tmpDir + "/routes.yaml"}
	w.writeEnvoyRoutes([]Route{{Domain: malicious, Cluster: "test_cluster"}})

	content, err := os.ReadFile(w.routePath)
	if err != nil {
		t.Fatalf("failed to read routes.yaml: %v", err)
	}

	if strings.Contains(string(content), "\n  - name: injected") {
		t.Error("YAML injection not sanitized")
	}
}
