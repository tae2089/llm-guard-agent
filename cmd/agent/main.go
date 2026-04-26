package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/imtaebin/llm-guard-agent/pkg/ebpf"
	"github.com/imtaebin/llm-guard-agent/pkg/otel"
	"github.com/imtaebin/llm-guard-agent/pkg/policy"
)

func main() {
	if err := run(); err != nil {
		log.Printf("Fatal error: %v", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Initialize OTel
	otelAddr := os.Getenv("OTEL_COLLECTOR_ADDR")
	if otelAddr == "" {
		otelAddr = "localhost:4317"
	}
	shutdown, err := otel.InitOTel(ctx, "llm-guard-agent", otelAddr)
	if err != nil {
		return fmt.Errorf("failed to initialize OTel: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := shutdown(shutdownCtx); err != nil {
			log.Printf("OTel shutdown error: %v", err)
		} else {
			log.Println("OTel flushed successfully.")
		}
	}()

	// 2. Start eBPF Monitor
	monitor, err := ebpf.NewMonitor()
	if err != nil {
		log.Printf("[WARN] Failed to start eBPF monitor (BPF-LSM might not be supported): %v", err)
		log.Printf("[WARN] Falling back to AppArmor enforcement mode only.")
	} else {
		defer monitor.Close()
		go monitor.Start(ctx)
	}

	// Initialize Enforcers (Hybrid Enforcement)
	var enforcers []policy.Enforcer
	appArmorEnforcer := policy.NewAppArmorEnforcer("")
	enforcers = append(enforcers, appArmorEnforcer)

	var policyMonitor policy.PolicyMonitor
	if monitor != nil {
		policyMonitor = monitor
	} else {
		mockMonitor, _ := ebpf.NewMonitor()
		policyMonitor = mockMonitor
	}

	// 3. Initialize OTel Bridge for HTTP Context propagation
	var bridge *otel.Bridge
	if monitor != nil {
		bridge = otel.NewBridge(monitor)
	} else {
		mockMonitor, _ := ebpf.NewMonitor()
		bridge = otel.NewBridge(mockMonitor)
	}

	// Initialize HTTP client wrapper to ensure valid linkage
	// We no longer set HTTP_PROXY. We rely entirely on the eBPF Transparent Proxy or Node-Local proxy.
	_ = bridge.TraceHTTPClient(&http.Client{Timeout: 10 * time.Second})

	// 4. Start CRD Policy Watcher
	log.Println("Starting K8s CRD Policy Watcher...")
	watcher, err := policy.NewWatcher(policyMonitor, enforcers, "/etc/envoy/routes/routes.yaml", "default", "default-policy")
	if err != nil {
		log.Printf("[WARN] Failed to initialize Policy Watcher (Will run without dynamic updates): %v", err)
	} else {
		go watcher.Start(ctx)
	}

	log.Println("Agent is running in background. Press Ctrl+C to exit.")
	<-ctx.Done()
	return nil
}
