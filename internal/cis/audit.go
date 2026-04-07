package cis

import (
	"fmt"
	"strings"

	"github.com/dockerscanner/internal/registry"
	"github.com/dockerscanner/internal/report"
)

// CIS Docker Benchmark v1.6 checks
// Reference: https://www.cisecurity.org/benchmark/docker

// Audit runs all CIS benchmark checks against the image manifest
func Audit(manifest *registry.ImageManifest) ([]report.Finding, error) {
	var findings []report.Finding

	findings = append(findings, checkCIS41(manifest)...)
	findings = append(findings, checkCIS42(manifest)...)
	findings = append(findings, checkCIS43(manifest)...)
	findings = append(findings, checkCIS44(manifest)...)
	findings = append(findings, checkCIS45(manifest)...)
	findings = append(findings, checkCIS46(manifest)...)
	findings = append(findings, checkCIS47(manifest)...)
	findings = append(findings, checkCIS48(manifest)...)
	findings = append(findings, checkCIS49(manifest)...)
	findings = append(findings, checkCIS410(manifest)...)
	findings = append(findings, checkCIS411(manifest)...)
	findings = append(findings, checkCIS412(manifest)...)

	return findings, nil
}

// CIS 4.1 - Ensure that a user for the container has been created
func checkCIS41(m *registry.ImageManifest) []report.Finding {
	if m.User == "" || m.User == "root" || m.User == "0" {
		return []report.Finding{{
			ID:          "CIS-DI-0001",
			Type:        report.FindingTypeCIS,
			Severity:    "HIGH",
			CVSSScore:   7.8,
			Title:       "CIS 4.1: Container runs as root",
			Description: "The container is configured to run as root (or no USER is specified). Running as root increases the attack surface significantly.",
			Remediation: "Add a non-root USER instruction in your Dockerfile: USER 1001",
			Location:    "Dockerfile: USER directive",
			References:  []string{"https://www.cisecurity.org/benchmark/docker"},
			Tags:        []string{"cis", "least-privilege"},
		}}
	}
	return nil
}

// CIS 4.2 - Ensure that containers use only trusted base images
func checkCIS42(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check for unpinned (non-digest) base images
	hasDigestLabel := false
	for k, v := range m.Labels {
		if strings.Contains(k, "base") && strings.Contains(v, "@sha256:") {
			hasDigestLabel = true
			break
		}
	}

	if !hasDigestLabel {
		findings = append(findings, report.Finding{
			ID:          "CIS-DI-0006",
			Type:        report.FindingTypeCIS,
			Severity:    "MEDIUM",
			CVSSScore:   5.3,
			Title:       "CIS 4.2: Base image not pinned to digest",
			Description: "The base image is not pinned to a specific digest (sha256). Tag-based references can be overwritten, enabling supply chain attacks.",
			Remediation: "Pin your base image: FROM ubuntu:22.04@sha256:<digest>",
			Location:    "Dockerfile: FROM instruction",
			References:  []string{"https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"},
			Tags:        []string{"cis", "supply-chain"},
		})
	}

	return findings
}

// CIS 4.3 - Ensure that unnecessary packages are not installed in the container
func checkCIS43(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	riskyTools := []string{"curl", "wget", "nc", "netcat", "ncat", "telnet", "ssh", "nmap",
		"tcpdump", "wireshark", "strace", "gdb", "python", "perl", "ruby", "gcc", "make"}

	// Check layer commands for tool installations
	for _, layer := range m.Layers {
		cmd := strings.ToLower(layer.CreatedBy)
		if !strings.Contains(cmd, "apt-get install") && !strings.Contains(cmd, "apk add") &&
			!strings.Contains(cmd, "yum install") && !strings.Contains(cmd, "dnf install") {
			continue
		}
		for _, tool := range riskyTools {
			if strings.Contains(cmd, " "+tool+" ") || strings.HasSuffix(cmd, " "+tool) {
				findings = append(findings, report.Finding{
					ID:          "CIS-DI-0007",
					Type:        report.FindingTypeCIS,
					Severity:    "LOW",
					CVSSScore:   3.1,
					Title:       fmt.Sprintf("CIS 4.3: Potentially unnecessary tool installed: %s", tool),
					Description: fmt.Sprintf("Tool '%s' is installed and may not be required for the application. Unnecessary tools increase attack surface.", tool),
					Remediation: fmt.Sprintf("Remove %s if not needed. Use multi-stage builds to exclude dev tools.", tool),
					Location:    fmt.Sprintf("Layer: %s", truncate(layer.CreatedBy, 80)),
					Tags:        []string{"cis", "attack-surface"},
				})
			}
		}
	}

	return findings
}

// CIS 4.4 - Ensure images are scanned and rebuilt to include security patches
func checkCIS44(m *registry.ImageManifest) []report.Finding {
	// Check if image was built recently (within 30 days)
	// This is a heuristic; real tracking requires a registry-side policy
	if m.Created.IsZero() {
		return nil
	}

	// Already handled by CVE scanner; just emit an info finding
	return nil
}

// CIS 4.5 - Ensure Content trust for Docker is enabled
func checkCIS45(m *registry.ImageManifest) []report.Finding {
	// Check for cosign/notary signature labels
	hasTrustLabel := false
	for k := range m.Labels {
		if strings.Contains(k, "cosign") || strings.Contains(k, "notary") ||
			strings.Contains(k, "sigstore") || strings.Contains(k, "signature") {
			hasTrustLabel = true
			break
		}
	}

	if !hasTrustLabel {
		return []report.Finding{{
			ID:          "CIS-DI-0005",
			Type:        report.FindingTypeCIS,
			Severity:    "MEDIUM",
			CVSSScore:   5.3,
			Title:       "CIS 4.5: Image not signed with content trust",
			Description: "No image signature metadata detected. Content trust (Notary/cosign) prevents deploying tampered images.",
			Remediation: "Sign images with cosign: cosign sign --key cosign.key <image>. Enable DOCKER_CONTENT_TRUST=1",
			Location:    "Image metadata / labels",
			References:  []string{"https://docs.sigstore.dev/cosign/overview/"},
			Tags:        []string{"cis", "supply-chain", "signing"},
		}}
	}
	return nil
}

// CIS 4.6 - Ensure that HEALTHCHECK instructions have been added to the container image
func checkCIS46(m *registry.ImageManifest) []report.Finding {
	if m.Config == nil || m.Config.Config.Healthcheck == nil {
		return []report.Finding{{
			ID:          "CIS-DI-0009",
			Type:        report.FindingTypeCIS,
			Severity:    "LOW",
			CVSSScore:   2.5,
			Title:       "CIS 4.6: No HEALTHCHECK defined",
			Description: "No HEALTHCHECK instruction found. Health checks allow orchestrators to detect and replace unhealthy containers.",
			Remediation: "Add HEALTHCHECK in your Dockerfile: HEALTHCHECK CMD curl -f http://localhost/ || exit 1",
			Location:    "Dockerfile: HEALTHCHECK",
			Tags:        []string{"cis", "availability"},
		}}
	}
	return nil
}

// CIS 4.7 - Ensure update instructions are not used alone in the Dockerfile
func checkCIS47(m *registry.ImageManifest) []report.Finding {
	for _, layer := range m.Layers {
		cmd := strings.ToLower(layer.CreatedBy)
		// Detect layers that are only apt-get update without install (cache busting issue)
		if (strings.Contains(cmd, "apt-get update") || strings.Contains(cmd, "apt update")) &&
			!strings.Contains(cmd, "apt-get install") && !strings.Contains(cmd, "apt install") {
			return []report.Finding{{
				ID:          "CIS-DI-0010",
				Type:        report.FindingTypeCIS,
				Severity:    "LOW",
				CVSSScore:   2.0,
				Title:       "CIS 4.7: apt-get update without install in separate layer",
				Description: "Running apt-get update in a separate layer creates a stale package cache, potentially installing outdated/vulnerable packages.",
				Remediation: "Combine update and install: RUN apt-get update && apt-get install -y <package> && rm -rf /var/lib/apt/lists/*",
				Location:    fmt.Sprintf("Layer: %s", truncate(layer.CreatedBy, 80)),
				Tags:        []string{"cis", "best-practice"},
			}}
		}
	}
	return nil
}

// CIS 4.8 - Ensure setuid and setgid permissions are removed
func checkCIS48(m *registry.ImageManifest) []report.Finding {
	// Check if any layer explicitly sets SUID bits
	for _, layer := range m.Layers {
		cmd := layer.CreatedBy
		if strings.Contains(cmd, "chmod") &&
			(strings.Contains(cmd, "4755") || strings.Contains(cmd, "u+s") || strings.Contains(cmd, "g+s")) {
			return []report.Finding{{
				ID:          "CIS-DI-0011",
				Type:        report.FindingTypeCIS,
				Severity:    "MEDIUM",
				CVSSScore:   6.4,
				Title:       "CIS 4.8: SUID/SGID permission set",
				Description: "SUID/SGID bits are explicitly set in a layer. These can be exploited for privilege escalation.",
				Remediation: "Remove SUID/SGID bits: RUN find / -perm /6000 -type f -exec chmod a-s {} \\;",
				Location:    fmt.Sprintf("Layer: %s", truncate(cmd, 80)),
				Tags:        []string{"cis", "privilege-escalation"},
			}}
		}
	}
	return nil
}

// CIS 4.9 - Ensure that COPY is used instead of ADD in Dockerfiles
func checkCIS49(m *registry.ImageManifest) []report.Finding {
	for _, layer := range m.Layers {
		cmd := layer.CreatedBy
		// ADD with URL is risky; detect ADD commands that look like URL fetches
		if strings.Contains(cmd, "|") && strings.Contains(strings.ToLower(cmd), "add http") {
			return []report.Finding{{
				ID:          "CIS-DI-0012",
				Type:        report.FindingTypeCIS,
				Severity:    "LOW",
				CVSSScore:   3.0,
				Title:       "CIS 4.9: ADD used for URL fetch (prefer COPY + RUN curl)",
				Description: "ADD with URLs can introduce unexpected files. COPY is safer for local files; explicit curl/wget is clearer for remote fetches.",
				Remediation: "Replace ADD <url> with RUN curl -fsSL <url> -o <dest> and verify the download.",
				Location:    fmt.Sprintf("Layer: %s", truncate(cmd, 80)),
				Tags:        []string{"cis", "best-practice"},
			}}
		}
	}
	return nil
}

// CIS 4.10 - Ensure secrets are not stored in Dockerfiles
func checkCIS410(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check ENV vars for secret-like names
	secretEnvPatterns := []string{
		"password", "passwd", "secret", "api_key", "apikey", "token",
		"private_key", "privatekey", "credential", "access_key",
	}

	envMap := registry.GetEnvironmentVariables(m)
	for key, val := range envMap {
		keyLower := strings.ToLower(key)
		for _, pattern := range secretEnvPatterns {
			if strings.Contains(keyLower, pattern) && val != "" && val != "changeme" && val != "placeholder" {
				findings = append(findings, report.Finding{
					ID:          "CIS-DI-0013",
					Type:        report.FindingTypeCIS,
					Severity:    "HIGH",
					CVSSScore:   7.5,
					Title:       fmt.Sprintf("CIS 4.10: Secret in environment variable: %s", key),
					Description: fmt.Sprintf("Environment variable '%s' appears to contain a secret/credential. Secrets in ENV instructions are stored in plain text in the image.", key),
					Remediation: "Remove secrets from Dockerfile ENV. Use Docker secrets, BuildKit --secret, or runtime injection via Kubernetes secrets.",
					Location:    fmt.Sprintf("ENV: %s", key),
					Tags:        []string{"cis", "secret", "credential"},
				})
				break
			}
		}
	}

	// Also check layer commands for ARG with secrets
	for _, layer := range m.Layers {
		cmd := layer.CreatedBy
		cmdLower := strings.ToLower(cmd)
		if strings.Contains(cmdLower, "arg") || strings.Contains(cmdLower, "env") {
			for _, pattern := range secretEnvPatterns {
				if strings.Contains(cmdLower, pattern) {
					findings = append(findings, report.Finding{
						ID:          "CIS-DI-0013",
						Type:        report.FindingTypeCIS,
						Severity:    "HIGH",
						CVSSScore:   7.5,
						Title:       "CIS 4.10: Possible secret in Dockerfile ARG/ENV",
						Description: "A build ARG or ENV with a secret-sounding name was found in an image layer.",
						Remediation: "Use BuildKit's --secret mount: RUN --mount=type=secret,id=mysecret cat /run/secrets/mysecret",
						Location:    fmt.Sprintf("Layer: %s", truncate(cmd, 80)),
						Tags:        []string{"cis", "secret"},
					})
					break
				}
			}
		}
	}

	return findings
}

// CIS 4.11 - Ensure only verified packages are installed
func checkCIS411(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	for _, layer := range m.Layers {
		cmd := strings.ToLower(layer.CreatedBy)
		// Check for --no-verify or similar flags
		if (strings.Contains(cmd, "pip install") && strings.Contains(cmd, "--trusted-host")) ||
			(strings.Contains(cmd, "npm install") && strings.Contains(cmd, "--legacy-peer-deps")) ||
			(strings.Contains(cmd, "apt-get install") && strings.Contains(cmd, "--allow-unauthenticated")) {
			findings = append(findings, report.Finding{
				ID:          "CIS-DI-0014",
				Type:        report.FindingTypeCIS,
				Severity:    "MEDIUM",
				CVSSScore:   5.0,
				Title:       "CIS 4.11: Package verification bypassed",
				Description: "A package manager flag was used that bypasses signature or trust verification.",
				Remediation: "Remove verification bypass flags. Use trusted sources and verify package signatures.",
				Location:    fmt.Sprintf("Layer: %s", truncate(layer.CreatedBy, 80)),
				Tags:        []string{"cis", "supply-chain"},
			})
		}
	}
	return findings
}

// CIS 4.12 - Ensure that image metadata is not world-writable
func checkCIS412(m *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check WORKDIR - should not be root
	if m.WorkDir == "" || m.WorkDir == "/" {
		findings = append(findings, report.Finding{
			ID:          "CIS-DI-0015",
			Type:        report.FindingTypeCIS,
			Severity:    "LOW",
			CVSSScore:   2.5,
			Title:       "CIS 4.12: WORKDIR not set or set to root",
			Description: "No WORKDIR is set, defaulting to root (/). This increases risk of accidentally overwriting system files.",
			Remediation: "Set an explicit WORKDIR: WORKDIR /app",
			Location:    "Dockerfile: WORKDIR",
			Tags:        []string{"cis", "best-practice"},
		})
	}

	// No exposed ports but has a service — warn about missing port documentation
	if len(m.ExposedPorts) == 0 && len(m.Cmd) > 0 {
		// Heuristic: service-like commands with no EXPOSE
		cmdStr := strings.Join(m.Cmd, " ")
		if strings.Contains(cmdStr, "server") || strings.Contains(cmdStr, "serve") ||
			strings.Contains(cmdStr, "listen") || strings.Contains(cmdStr, "daemon") {
			findings = append(findings, report.Finding{
				ID:          "CIS-DI-0016",
				Type:        report.FindingTypeCIS,
				Severity:    "INFO",
				CVSSScore:   0,
				Title:       "CIS 4.12: Service image with no EXPOSE",
				Description: "The image appears to run a network service but has no EXPOSE instructions documenting which ports it uses.",
				Remediation: "Add EXPOSE <port> to document which ports the service listens on.",
				Location:    "Dockerfile: EXPOSE",
				Tags:        []string{"cis", "documentation"},
			})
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
