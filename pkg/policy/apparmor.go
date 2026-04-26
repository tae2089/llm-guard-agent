package policy

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
)

type AppArmorEnforcer struct {
	profileDir string
}

func NewAppArmorEnforcer(profileDir string) *AppArmorEnforcer {
	if profileDir == "" {
		profileDir = "/etc/apparmor.d"
	}
	return &AppArmorEnforcer{profileDir: profileDir}
}

func (a *AppArmorEnforcer) Name() string {
	return "AppArmor"
}

func (a *AppArmorEnforcer) UpdatePolicy(cgroupIds []uint64, blockedPaths []string) error {
	// For demo/hybrid purposes, we generate a generic profile for the agent
	// In a real-world KubeArmor-like setup, we'd inject this profile name into Pod annotations
	// or use a host-level daemon to enforce it on specific container PIDs.
	
	profileName := "llm-guard-agent-profile"
	
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("abi <abi/3.0>,\n\nprofile %s flags=(attach_disconnected,mediate_deleted) {\n", profileName))
	sb.WriteString("  # Default allow for everything else (for demo purposes)\n")
	sb.WriteString("  file,\n  network,\n  capability,\n\n")
	
	sb.WriteString("  # Explicit Deny Rules from CRD\n")
	for _, path := range blockedPaths {
		sb.WriteString(fmt.Sprintf("  deny %s x,\n", path))
	}
	
	sb.WriteString("}\n")

	profilePath := fmt.Sprintf("%s/%s", a.profileDir, profileName)
	if err := os.WriteFile(profilePath, []byte(sb.String()), 0644); err != nil {
		return fmt.Errorf("failed to write apparmor profile: %w", err)
	}

	// Try to load the profile into the kernel if apparmor_parser exists on the host
	cmd := exec.Command("apparmor_parser", "-r", "-W", profilePath)
	if output, err := cmd.CombinedOutput(); err != nil {
		// Just log the warning, don't fail the whole sync process
		log.Printf("[WARN] AppArmor profile generated but failed to load into kernel (apparmor_parser might be missing): %v, output: %s", err, output)
	} else {
		log.Printf("[APPARMOR] Successfully loaded AppArmor profile: %s", profileName)
	}

	return nil
}

func (a *AppArmorEnforcer) ClearPolicy() error {
	// In a full implementation, we would unload the profile using apparmor_parser -R
	return nil
}
