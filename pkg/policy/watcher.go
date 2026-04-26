package policy

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

type PolicyMonitor interface {
	SetSensitiveFiles([]string) error
	SetGlobalPolicyMask(uint32) error
	SetFileAttribute(string, uint32) error
	ClearFileAttributes() error
	ClearSensitiveFiles() error
	AddTargetCgroup(uint64) error
	ClearTargetCgroups() error
}

// Enforcer handles the actual blocking mechanics (e.g., eBPF LSM, AppArmor, SELinux)
type Enforcer interface {
	UpdatePolicy(cgroupIds []uint64, blockedPaths []string) error
	ClearPolicy() error
	Name() string
}

type Route struct {
	Domain  string
	Cluster string
}

type Watcher struct {
	monitor    PolicyMonitor
	enforcers  []Enforcer
	dynClient  dynamic.Interface
	kubeClient kubernetes.Interface
	routePath  string
	namespace  string
	policyName string
}

func NewWatcher(monitor PolicyMonitor, enforcers []Enforcer, routePath, namespace, policyName string) (*Watcher, error) {
	// Try in-cluster config first, fallback to out-of-cluster
	config, err := rest.InClusterConfig()
	if err != nil {
		kubeconfig := os.Getenv("KUBECONFIG")
		if kubeconfig == "" {
			kubeconfig = os.Getenv("HOME") + "/.kube/config"
		}
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("failed to build kubeconfig: %v", err)
		}
	}

	dynClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create dynamic client: %v", err)
	}

	kubeClient, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes client: %v", err)
	}

	return &Watcher{
		monitor:    monitor,
		enforcers:  enforcers,
		dynClient:  dynClient,
		kubeClient: kubeClient,
		routePath:  routePath,
		namespace:  namespace,
		policyName: policyName,
	}, nil
}

func (w *Watcher) Start(ctx context.Context) {
	log.Println("[WATCHER] Starting K8s CRD Watcher for LlmGuardPolicy using Informers...")

	gvr := schema.GroupVersionResource{
		Group:    "security.local",
		Version:  "v1alpha1",
		Resource: "llmguardpolicies",
	}

	// Set a 10-minute resync period to ensure eBPF state remains consistent
	// even if API server events are missed due to network partitions.
	factory := dynamicinformer.NewDynamicSharedInformerFactory(w.dynClient, 10*time.Minute)
	informer := factory.ForResource(gvr).Informer()

	handleEvent := func(obj interface{}) {
		unstruct, ok := obj.(*unstructured.Unstructured)
		if !ok {
			return
		}
		if unstruct.GetNamespace() == w.namespace && unstruct.GetName() == w.policyName {
			w.syncPolicy(ctx, unstruct)
		}
	}

	informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: handleEvent,
		UpdateFunc: func(oldObj, newObj interface{}) {
			handleEvent(newObj)
		},
		DeleteFunc: func(obj interface{}) {
			unstruct, ok := obj.(*unstructured.Unstructured)
			if ok && unstruct.GetNamespace() == w.namespace && unstruct.GetName() == w.policyName {
				// Handle deletion by reverting to safe defaults
				w.monitor.SetSensitiveFiles(nil)
				w.monitor.SetGlobalPolicyMask(0)
				w.monitor.ClearTargetCgroups()
				w.writeEnvoyRoutes(nil)
			}
		},
	})

	go informer.Run(ctx.Done())

	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		log.Fatalf("[WATCHER] FATAL: Timed out waiting for caches to sync. Cannot enforce policy.")
	}

	// Periodically refresh Cgroup IDs because Pods might restart
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Re-sync policy to pick up new Cgroup IDs for restarted pods
				unstruct, err := w.dynClient.Resource(gvr).Namespace(w.namespace).Get(ctx, w.policyName, metav1.GetOptions{})
				if err == nil {
					w.syncPolicy(ctx, unstruct)
				}
			}
		}
	}()

	// Ensure we block until context is cancelled
	<-ctx.Done()
	log.Println("[WATCHER] Stopping watcher...")
}

func sanitizeDomain(d string) string {
	d = strings.ReplaceAll(d, "\"", "\\\"")
	d = strings.ReplaceAll(d, "\n", "")
	d = strings.ReplaceAll(d, "\r", "")
	return d
}

func (w *Watcher) syncPolicy(ctx context.Context, unstruct *unstructured.Unstructured) {
	spec, ok := unstruct.Object["spec"].(map[string]interface{})
	if !ok {
		return
	}

	// Always clear existing eBPF maps before applying new policy to prevent stale rules
	if err := w.monitor.ClearSensitiveFiles(); err != nil {
		log.Printf("[WATCHER] ClearSensitiveFiles failed: %v", err)
	}
	if err := w.monitor.ClearFileAttributes(); err != nil {
		log.Printf("[WATCHER] ClearFileAttributes failed: %v", err)
	}
	if err := w.monitor.ClearTargetCgroups(); err != nil {
		log.Printf("[WATCHER] ClearTargetCgroups failed: %v", err)
	}

	// 1. Resolve Target Cgroups from Pod Selector
	if selectorObj, hasSelector := spec["selector"]; hasSelector {
		if selector, ok := selectorObj.(map[string]interface{}); ok {
			if matchLabelsObj, hasLabels := selector["matchLabels"]; hasLabels {
				if matchLabels, ok := matchLabelsObj.(map[string]interface{}); ok {
					w.resolveAndApplyCgroups(ctx, matchLabels)
				}
			}
		}
	} else {
		// If no selector, target EVERYTHING with app=agent for demo
		w.resolveAndApplyCgroups(ctx, map[string]interface{}{"app": "agent"})
	}

	// 2. Extract Sensitive Files
	sensitiveFiles := []string{}
	if files, ok := spec["sensitiveFiles"].([]interface{}); ok {
		for _, f := range files {
			sensitiveFiles = append(sensitiveFiles, fmt.Sprintf("%v", f))
		}
	}

	// 3. Extract Egress Whitelist
	whitelist := []Route{}
	if domainsObj, ok := spec["egressWhitelist"]; ok {
		if domains, ok := domainsObj.([]interface{}); ok {
			for _, d := range domains {
				if item, isMap := d.(map[string]interface{}); isMap {
					domObj, hasDom := item["domain"]
					clusObj, hasClus := item["cluster"]

					dom, _ := domObj.(string)
					clus, _ := clusObj.(string)

					if hasDom && dom != "" {
						if !hasClus || clus == "" {
							clus = "openai_service"
						}
						whitelist = append(whitelist, Route{Domain: dom, Cluster: clus})
					}
				}
			}
		}
	}

	// 4. Extract Process Execution Policy
	globalMask := uint32(0)
	var blockedPaths []string

	if procExecObj, hasProc := spec["processExecution"]; hasProc {
		if procExec, ok := procExecObj.(map[string]interface{}); ok {
			defaultAction := "Block"
			if actionObj, hasAction := procExec["action"]; hasAction {
				if action, ok := actionObj.(string); ok {
					defaultAction = action
				}
			}

			if defaultAction == "Block" {
				globalMask = 0x1 // Default block flag
			}

			if matchPathsObj, hasPaths := procExec["matchPaths"]; hasPaths {
				if matchPaths, ok := matchPathsObj.([]interface{}); ok {
					for _, p := range matchPaths {
						if pathMap, isMap := p.(map[string]interface{}); isMap {
							if pathObj, pathExists := pathMap["path"]; pathExists {
								if pathStr, ok := pathObj.(string); ok {
									blockedPaths = append(blockedPaths, pathStr)
									// Apply default attribute 0x1 to matched paths for eBPF
									if err := w.monitor.SetFileAttribute(pathStr, 0x1); err != nil {
										log.Printf("[WATCHER] SetFileAttribute failed for %s: %v", pathStr, err)
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// Dispatch to Hybrid Enforcers (e.g., AppArmor)
	for _, enforcer := range w.enforcers {
		log.Printf("[WATCHER] Dispatching policy to %s Enforcer", enforcer.Name())
		if err := enforcer.UpdatePolicy(nil, blockedPaths); err != nil {
			log.Printf("[WARN] %s Enforcer failed to update policy: %v", enforcer.Name(), err)
		}
	}

	// Update eBPF Maps
	if err := w.monitor.SetSensitiveFiles(sensitiveFiles); err != nil {
		log.Printf("[WATCHER] SetSensitiveFiles failed: %v", err)
	}
	if err := w.monitor.SetGlobalPolicyMask(globalMask); err != nil {
		log.Printf("[WATCHER] SetGlobalPolicyMask failed: %v", err)
	}

	// Update Envoy routes.yaml
	w.writeEnvoyRoutes(whitelist)
}

func (w *Watcher) resolveAndApplyCgroups(ctx context.Context, matchLabels map[string]interface{}) {
	labelSelector := []string{}
	for k, v := range matchLabels {
		labelSelector = append(labelSelector, fmt.Sprintf("%s=%v", k, v))
	}

	pods, err := w.kubeClient.CoreV1().Pods(w.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: strings.Join(labelSelector, ","),
	})
	if err != nil {
		log.Printf("[WATCHER] Failed to list pods for targeting: %v", err)
		return
	}

	for _, pod := range pods.Items {
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}

		for _, status := range pod.Status.ContainerStatuses {
			if status.ContainerID == "" {
				continue
			}

			parts := strings.Split(status.ContainerID, "://")
			if len(parts) < 2 {
				continue
			}
			cid := parts[1]

			cgroupId, err := getCgroupIdByContainerId(cid)
			if err != nil {
				continue
			}

			if err := w.monitor.AddTargetCgroup(cgroupId); err != nil {
				log.Printf("[WATCHER] Failed to add target cgroup %d: %v", cgroupId, err)
			} else {
				log.Printf("[WATCHER] Protecting container %s (Cgroup ID: %d)", cid, cgroupId)
			}
		}
	}
}

func getCgroupIdByContainerId(cid string) (uint64, error) {
	var foundPath string
	
	// In some environments (like Kind), the actual running cgroup might not perfectly match the raw CID,
	// or it might be deeply nested. We search for any directory matching the CID string.
	_ = filepath.Walk("/sys/fs/cgroup", func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.IsDir() {
			return nil
		}
		if strings.Contains(path, cid) {
			foundPath = path
			return filepath.SkipAll // Stop searching once found
		}
		return nil
	})

	// Fallback to searching without "cri-containerd-" prefix if the first attempt fails
	if foundPath == "" {
		_ = filepath.Walk("/sys/fs/cgroup", func(path string, info os.FileInfo, err error) error {
			if err != nil || !info.IsDir() {
				return nil
			}
			// Sometimes containerd truncates or alters the CID in cgroup path
			if len(cid) > 12 && strings.Contains(path, cid[:12]) {
				foundPath = path
				return filepath.SkipAll
			}
			return nil
		})
	}

	if foundPath == "" {
		return 0, fmt.Errorf("cgroup path not found for container %s", cid)
	}

	// We found the directory. Now get its inode to obtain the Cgroup ID.
	var stat syscall.Stat_t
	if err := syscall.Stat(foundPath, &stat); err != nil {
		return 0, err
	}

	return stat.Ino, nil
}

func (w *Watcher) writeEnvoyRoutes(routes []Route) {
	// Create Envoy RTDS YAML content
	var sb strings.Builder
	sb.WriteString("resources:\n")
	sb.WriteString("- \"@type\": type.googleapis.com/envoy.config.route.v3.RouteConfiguration\n")
	sb.WriteString("  name: egress_route\n")
	sb.WriteString("  virtual_hosts:\n")

	for _, route := range routes {
		domain := sanitizeDomain(route.Domain)
		cluster := sanitizeDomain(route.Cluster)

		// Replace dots with underscores for valid host names
		hostName := strings.ReplaceAll(domain, ".", "_")
		sb.WriteString(fmt.Sprintf("  - name: %s\n", hostName))
		sb.WriteString(fmt.Sprintf("    domains: [\"%s\"]\n", domain))
		sb.WriteString("    routes:\n")
		sb.WriteString("    - match:\n")
		sb.WriteString("        prefix: \"/\"\n")
		sb.WriteString("      route:\n")
		sb.WriteString(fmt.Sprintf("        cluster: %s\n", cluster))
	}

	// Default Block All
	sb.WriteString("  - name: block_all\n")
	sb.WriteString("    domains: [\"*\"]\n")
	sb.WriteString("    routes:\n")
	sb.WriteString("    - match:\n")
	sb.WriteString("        prefix: \"/\"\n")
	sb.WriteString("      direct_response:\n")
	sb.WriteString("        status: 403\n")
	sb.WriteString("        body:\n")
	sb.WriteString("          inline_string: \"Forbidden: Domain not whitelisted for egress (Dynamic).\"\n")

	content := sb.String()

	// Ensure the parent directory exists
	dir := filepath.Dir(w.routePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Printf("[WATCHER] Failed to create directory for route file: %v", err)
		return
	}

	// Atomic write: write to temp file then rename
	tmpPath := w.routePath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), 0644); err != nil {
		log.Printf("[WATCHER] Failed to write temp route file: %v", err)
		return
	}
	
	// Explicitly chmod to bypass any restrictive umask that os.WriteFile might suffer from
	if err := os.Chmod(tmpPath, 0644); err != nil {
		log.Printf("[WATCHER] Failed to chmod temp route file: %v", err)
		return
	}

	if err := os.Rename(tmpPath, w.routePath); err != nil {
		log.Printf("[WATCHER] Failed to update envoy routes: %v", err)
		return
	}

	log.Printf("[WATCHER] Envoy RTDS updated successfully with %d domains.", len(routes))
}
