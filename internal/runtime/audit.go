package runtime

import (
	"fmt"
	"strings"

	"github.com/dockerscanner/internal/registry"
	"github.com/dockerscanner/internal/report"
)

// Audit checks the image configuration for risky runtime settings
func Audit(manifest *registry.ImageManifest) ([]report.Finding, error) {
	var findings []report.Finding

	findings = append(findings, checkPrivilegedIndicators(manifest)...)
	findings = append(findings, checkSensitiveMounts(manifest)...)
	findings = append(findings, checkNetworkMode(manifest)...)
	findings = append(findings, checkCapabilities(manifest)...)
	findings = append(findings, checkResourceLimits(manifest)...)
	findings = append(findings, checkSeccompApparmor(manifest)...)
	findings = append(findings, checkReadOnlyFS(manifest)...)
	findings = append(findings, checkSSHD(manifest)...)
	findings = append(findings, checkPrivilegedPorts(manifest)...)
	findings = append(findings, checkDebugTools(manifest)...)

	return findings, nil
}

// checkPrivilegedIndicators looks for indicators the image expects to run privileged
func checkPrivilegedIndicators(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check labels explicitly requesting privileged mode
	for k, v := range m.Labels {
		kl := strings.ToLower(k)
		vl := strings.ToLower(v)
		if (strings.Contains(kl, "privileged") || strings.Contains(vl, "privileged")) &&
			(strings.Contains(vl, "true") || strings.Contains(vl, "yes") || strings.Contains(vl, "1")) {
			findings = append(findings, report.Finding{
				ID:          "RUNTIME-001",
				Type:        report.FindingTypeRuntime,
				Severity:    "CRITICAL",
				CVSSScore:   9.0,
				Title:       "Image labeled to require privileged mode",
				Description: fmt.Sprintf("Label '%s=%s' indicates this container expects to run in privileged mode, giving it full host access.", k, v),
				Remediation: "Remove the privileged requirement. Use specific capabilities with --cap-add instead.",
				Location:    fmt.Sprintf("Label: %s=%s", k, v),
				References:  []string{"https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities"},
				Tags:        []string{"runtime", "privileged"},
			})
		}
	}

	// Check if securityContext annotations are set
	for k, v := range m.Labels {
		if strings.Contains(strings.ToLower(k), "security") {
			_ = v
		}
	}

	return findings
}

// checkSensitiveMounts detects volumes that mount sensitive host paths
func checkSensitiveMounts(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	sensitivePaths := map[string]struct {
		severity string
		score    float64
		reason   string
	}{
		"/":                {"CRITICAL", 9.8, "Full host filesystem access"},
		"/etc":             {"CRITICAL", 9.0, "Host /etc gives access to system config and shadow files"},
		"/proc":            {"HIGH", 8.5, "Host /proc enables container escape and process manipulation"},
		"/sys":             {"HIGH", 8.0, "Host /sys access can enable privilege escalation"},
		"/dev":             {"HIGH", 8.0, "Host /dev access allows device manipulation"},
		"/var/run/docker.sock": {"CRITICAL", 9.5, "Docker socket mount enables full container escape to host"},
		"/run/docker.sock": {"CRITICAL", 9.5, "Docker socket mount enables full container escape to host"},
		"/root":            {"HIGH", 7.5, "Host root home directory exposed"},
		"/home":            {"MEDIUM", 5.5, "Host user home directories exposed"},
		"/var/lib/docker": {"HIGH", 8.0, "Docker data directory access enables layer extraction"},
	}

	for path := range m.Volumes {
		if info, dangerous := sensitivePaths[path]; dangerous {
			findings = append(findings, report.Finding{
				ID:          "RUNTIME-002",
				Type:        report.FindingTypeRuntime,
				Severity:    info.severity,
				CVSSScore:   info.score,
				Title:       fmt.Sprintf("Sensitive volume mount declared: %s", path),
				Description: fmt.Sprintf("Volume at '%s': %s. This can enable container escape or data exfiltration.", path, info.reason),
				Remediation: "Remove the sensitive mount. Use specific paths and read-only mounts where possible.",
				Location:    fmt.Sprintf("VOLUME: %s", path),
				Tags:        []string{"runtime", "volume", "mount"},
			})
		}
	}

	return findings
}

// checkNetworkMode detects host network mode indicators
func checkNetworkMode(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	for k, v := range m.Labels {
		kl := strings.ToLower(k)
		vl := strings.ToLower(v)
		if strings.Contains(kl, "network") && strings.Contains(vl, "host") {
			findings = append(findings, report.Finding{
				ID:          "RUNTIME-003",
				Type:        report.FindingTypeRuntime,
				Severity:    "HIGH",
				CVSSScore:   8.0,
				Title:       "Host network mode configured",
				Description: "Container is configured to use host network mode, bypassing network isolation and potentially exposing host services.",
				Remediation: "Use bridge or overlay networks. Only use host networking when absolutely required.",
				Location:    fmt.Sprintf("Label: %s=%s", k, v),
				Tags:        []string{"runtime", "network"},
			})
		}
	}

	return findings
}

// checkCapabilities looks for dangerous Linux capabilities
func checkCapabilities(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	dangerousCapabilities := map[string]struct {
		severity string
		score    float64
		reason   string
	}{
		"CAP_SYS_ADMIN":    {"CRITICAL", 9.0, "Near-unlimited system privileges, equivalent to root"},
		"CAP_NET_ADMIN":    {"HIGH", 7.5, "Network administration: modify routing, firewall, interfaces"},
		"CAP_SYS_PTRACE":   {"HIGH", 8.0, "Can trace and inject into any process"},
		"CAP_SYS_MODULE":   {"CRITICAL", 9.5, "Can load/unload kernel modules, enabling kernel exploits"},
		"CAP_SYS_RAWIO":    {"HIGH", 8.0, "Raw I/O access, can read/write physical memory"},
		"CAP_NET_RAW":      {"MEDIUM", 6.0, "Raw socket access enabling packet sniffing"},
		"CAP_DAC_OVERRIDE": {"HIGH", 7.8, "Bypass DAC file permissions"},
		"CAP_SETUID":       {"HIGH", 7.5, "Can change process UID, enabling privilege escalation"},
		"CAP_SETGID":       {"MEDIUM", 6.0, "Can change process GID"},
		"CAP_SYS_CHROOT":   {"MEDIUM", 5.5, "Can use chroot, possibly escaping container"},
		"CAP_AUDIT_WRITE":  {"LOW", 3.0, "Can write to kernel audit log"},
	}

	// Check labels
	for k, v := range m.Labels {
		kl := strings.ToLower(k)
		if strings.Contains(kl, "cap") || strings.Contains(kl, "capabilit") {
			vu := strings.ToUpper(v)
			for capName, info := range dangerousCapabilities {
				if strings.Contains(vu, capName) || strings.Contains(vu, strings.TrimPrefix(capName, "CAP_")) {
					findings = append(findings, report.Finding{
						ID:          "RUNTIME-004",
						Type:        report.FindingTypeRuntime,
						Severity:    info.severity,
						CVSSScore:   info.score,
						Title:       fmt.Sprintf("Dangerous Linux capability: %s", capName),
						Description: fmt.Sprintf("%s is configured. %s", capName, info.reason),
						Remediation: fmt.Sprintf("Remove %s if not required. Audit which capabilities your application actually needs.", capName),
						Location:    fmt.Sprintf("Label: %s=%s", k, v),
						Tags:        []string{"runtime", "capability", "linux"},
					})
				}
			}
		}
	}

	// Check environment variable based capability requests
	envMap := registry.GetEnvironmentVariables(m)
	for key, val := range envMap {
		if strings.Contains(strings.ToLower(key), "capabilities") {
			for capName, info := range dangerousCapabilities {
				if strings.Contains(strings.ToUpper(val), capName) {
					findings = append(findings, report.Finding{
						ID:          "RUNTIME-004",
						Type:        report.FindingTypeRuntime,
						Severity:    info.severity,
						CVSSScore:   info.score,
						Title:       fmt.Sprintf("Dangerous Linux capability in ENV: %s", capName),
						Description: fmt.Sprintf("Environment variable %s requests %s: %s", key, capName, info.reason),
						Remediation: fmt.Sprintf("Remove capability request or use more targeted permissions."),
						Location:    fmt.Sprintf("ENV: %s", key),
						Tags:        []string{"runtime", "capability"},
					})
				}
			}
		}
	}

	return findings
}

// checkResourceLimits looks for missing resource constraints
func checkResourceLimits(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check if image has any resource limit labels (e.g., from docker-compose or k8s)
	hasMemLimit := false
	hasCPULimit := false

	for k := range m.Labels {
		kl := strings.ToLower(k)
		if strings.Contains(kl, "memory") || strings.Contains(kl, "mem-limit") {
			hasMemLimit = true
		}
		if strings.Contains(kl, "cpu") || strings.Contains(kl, "cpus") {
			hasCPULimit = true
		}
	}

	if !hasMemLimit {
		findings = append(findings, report.Finding{
			ID:          "RUNTIME-005",
			Type:        report.FindingTypeRuntime,
			Severity:    "LOW",
			CVSSScore:   3.0,
			Title:       "No memory limit annotations",
			Description: "No memory limit label found. Containers without memory limits can cause host OOM conditions and DoS.",
			Remediation: "Set memory limits: docker run --memory=512m ... or configure in Kubernetes resource limits.",
			Location:    "Container configuration",
			Tags:        []string{"runtime", "resource-limits"},
		})
	}

	if !hasCPULimit {
		findings = append(findings, report.Finding{
			ID:          "RUNTIME-006",
			Type:        report.FindingTypeRuntime,
			Severity:    "LOW",
			CVSSScore:   2.5,
			Title:       "No CPU limit annotations",
			Description: "No CPU limit label found. Containers without CPU limits can monopolize host CPU.",
			Remediation: "Set CPU limits: docker run --cpus=1.0 ... or configure in Kubernetes resource limits.",
			Location:    "Container configuration",
			Tags:        []string{"runtime", "resource-limits"},
		})
	}

	return findings
}

// checkSeccompApparmor looks for missing security profiles
func checkSeccompApparmor(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	hasSeccomp := false
	hasAppArmor := false

	for k, v := range m.Labels {
		kl := strings.ToLower(k)
		vl := strings.ToLower(v)
		if strings.Contains(kl, "seccomp") && vl != "unconfined" {
			hasSeccomp = true
		}
		if strings.Contains(kl, "apparmor") && vl != "unconfined" {
			hasAppArmor = true
		}
	}

	if !hasSeccomp {
		findings = append(findings, report.Finding{
			ID:          "RUNTIME-007",
			Type:        report.FindingTypeRuntime,
			Severity:    "MEDIUM",
			CVSSScore:   5.5,
			Title:       "No seccomp profile configured",
			Description: "No seccomp profile label found. Without seccomp, the container can make all syscalls, increasing attack surface.",
			Remediation: "Apply a seccomp profile: docker run --security-opt seccomp=/path/to/profile.json",
			Location:    "Container security configuration",
			References:  []string{"https://docs.docker.com/engine/security/seccomp/"},
			Tags:        []string{"runtime", "seccomp"},
		})
	}

	if !hasAppArmor {
		findings = append(findings, report.Finding{
			ID:          "RUNTIME-008",
			Type:        report.FindingTypeRuntime,
			Severity:    "LOW",
			CVSSScore:   3.5,
			Title:       "No AppArmor profile configured",
			Description: "No AppArmor profile label detected. AppArmor provides MAC-based access control.",
			Remediation: "Apply AppArmor: docker run --security-opt apparmor=docker-default",
			Location:    "Container security configuration",
			Tags:        []string{"runtime", "apparmor"},
		})
	}

	return findings
}

// checkReadOnlyFS checks if read-only root filesystem is configured
func checkReadOnlyFS(m *registry.ImageManifest) []report.Finding {
	for k, v := range m.Labels {
		if strings.Contains(strings.ToLower(k), "read-only") || strings.Contains(strings.ToLower(k), "readonly") {
			if strings.ToLower(v) == "true" {
				return nil // Good - read-only FS is configured
			}
		}
	}

	return []report.Finding{{
		ID:          "RUNTIME-009",
		Type:        report.FindingTypeRuntime,
		Severity:    "MEDIUM",
		CVSSScore:   5.0,
		Title:       "Read-only root filesystem not enforced",
		Description: "The container doesn't declare a read-only root filesystem. Writable root filesystems allow attackers to modify system files post-exploitation.",
		Remediation: "Run with --read-only flag: docker run --read-only --tmpfs /tmp <image>. Mount only necessary writable dirs.",
		Location:    "Container runtime configuration",
		Tags:        []string{"runtime", "filesystem"},
	}}
}

// checkSSHD detects SSH daemon running in containers (anti-pattern)
func checkSSHD(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	cmdStr := strings.Join(append(m.Cmd, m.Entrypoint...), " ")
	if strings.Contains(cmdStr, "sshd") || strings.Contains(cmdStr, "openssh") {
		findings = append(findings, report.Finding{
			ID:          "RUNTIME-010",
			Type:        report.FindingTypeRuntime,
			Severity:    "HIGH",
			CVSSScore:   7.0,
			Title:       "SSH daemon running in container",
			Description: "The container runs sshd. SSH in containers is an anti-pattern that increases attack surface and bypasses container security controls.",
			Remediation: "Use kubectl exec, docker exec, or a sidecar container for debugging. Remove sshd from production images.",
			Location:    "Container entrypoint/CMD",
			Tags:        []string{"runtime", "ssh", "anti-pattern"},
		})
	}

	// Check for SSH port exposure
	if _, exposed := m.ExposedPorts["22"]; exposed {
		findings = append(findings, report.Finding{
			ID:          "RUNTIME-011",
			Type:        report.FindingTypeRuntime,
			Severity:    "HIGH",
			CVSSScore:   7.5,
			Title:       "SSH port 22 exposed",
			Description: "Container exposes port 22 (SSH). This is an anti-pattern for containerized applications.",
			Remediation: "Remove EXPOSE 22. Use container-native access methods instead of SSH.",
			Location:    "EXPOSE 22",
			Tags:        []string{"runtime", "ssh", "port"},
		})
	}

	return findings
}

// checkPrivilegedPorts detects services binding to privileged ports (<1024)
func checkPrivilegedPorts(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	for port := range m.ExposedPorts {
		var portNum int
		fmt.Sscanf(port, "%d", &portNum)
		if portNum > 0 && portNum < 1024 && portNum != 80 && portNum != 443 {
			findings = append(findings, report.Finding{
				ID:          "RUNTIME-012",
				Type:        report.FindingTypeRuntime,
				Severity:    "LOW",
				CVSSScore:   3.0,
				Title:       fmt.Sprintf("Service on privileged port %d", portNum),
				Description: fmt.Sprintf("Container exposes privileged port %d (< 1024). Binding to these ports requires elevated privileges.", portNum),
				Remediation: "Use ports >= 1024 internally and map them at runtime. Avoid running services as root for privileged ports.",
				Location:    fmt.Sprintf("EXPOSE %s", port),
				Tags:        []string{"runtime", "port"},
			})
		}
	}

	return findings
}

// checkDebugTools detects debugging tools that shouldn't be in production images
func checkDebugTools(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	debugTools := []struct {
		name string
		desc string
	}{
		{"gdb", "GNU Debugger"},
		{"strace", "System call tracer"},
		{"ltrace", "Library call tracer"},
		{"valgrind", "Memory error detector"},
		{"perf", "Linux profiling tool"},
	}

	for _, layer := range m.Layers {
		cmd := strings.ToLower(layer.CreatedBy)
		for _, tool := range debugTools {
			if strings.Contains(cmd, " "+tool.name+" ") ||
				strings.Contains(cmd, " "+tool.name+"\n") ||
				strings.HasSuffix(cmd, " "+tool.name) {
				findings = append(findings, report.Finding{
					ID:          "RUNTIME-013",
					Type:        report.FindingTypeRuntime,
					Severity:    "LOW",
					CVSSScore:   3.5,
					Title:       fmt.Sprintf("Debug tool in production image: %s", tool.name),
					Description: fmt.Sprintf("%s (%s) is installed. Debug tools can be used by attackers for post-exploitation reconnaissance.", tool.name, tool.desc),
					Remediation: fmt.Sprintf("Remove %s from production images. Use multi-stage builds to exclude debug tools.", tool.name),
					Location:    fmt.Sprintf("Layer: %s", truncate(layer.CreatedBy, 80)),
					Tags:        []string{"runtime", "debug-tools"},
				})
			}
		}
	}

	return findings
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
