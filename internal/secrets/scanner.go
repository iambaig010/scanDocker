package secrets

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/dockerscanner/internal/registry"
	"github.com/dockerscanner/internal/report"
)

// SecretPattern defines a regex pattern for detecting a secret type
type SecretPattern struct {
	ID             string
	Name           string
	Regex          *regexp.Regexp
	Severity       string
	Description    string
	Remediation    string
	CVSSScore      float64
	MinEntropy     float64 // minimum Shannon entropy of the matched value (0 = no check)
	EntropyCapture int     // which regex capture group to entropy-check (0 = full match)
}

var patterns = []SecretPattern{
	{
		ID:          "SECRET-AWS-001",
		Name:        "AWS Access Key ID",
		Regex:       regexp.MustCompile(`(?:^|[^A-Z0-9])((?:AKIA|AGPA|AIPA|ANPA|ANVA|ASIA)[0-9A-Z]{16})(?:[^A-Z0-9]|$)`),
		Severity:    "CRITICAL",
		CVSSScore:   9.1,
		MinEntropy:  3.0, // real keys have high entropy; random strings in binaries often don't
		EntropyCapture: 1,
		Description: "AWS Access Key ID detected. Provides programmatic access to AWS services.",
		Remediation: "Rotate the key immediately in AWS IAM console. Use IAM roles instead of static credentials.",
	},
	{
		ID:          "SECRET-AWS-002",
		Name:        "AWS Secret Access Key",
		Regex:       regexp.MustCompile(`(?i)aws.{0,20}secret.{0,20}['"=:\s]([0-9a-zA-Z/+]{40})`),
		Severity:    "CRITICAL",
		CVSSScore:   9.1,
		MinEntropy:  4.0,
		EntropyCapture: 1,
		Description: "AWS Secret Access Key detected. Combined with an Access Key ID provides full AWS API access.",
		Remediation: "Rotate both keys. Store in AWS Secrets Manager or use IAM roles.",
	},
	{
		ID:          "SECRET-OPENAI-001",
		Name:        "OpenAI API Key",
		Regex:       regexp.MustCompile(`sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}`),
		Severity:    "HIGH",
		CVSSScore:   8.2,
		MinEntropy:  3.5,
		Description: "OpenAI API key detected. Allows unlimited API usage billed to your account.",
		Remediation: "Revoke at platform.openai.com. Use environment variables at runtime.",
	},
	{
		ID:          "SECRET-OPENAI-002",
		Name:        "OpenAI API Key (Project)",
		Regex:       regexp.MustCompile(`sk-proj-[a-zA-Z0-9\-_]{50,}`),
		Severity:    "HIGH",
		CVSSScore:   8.2,
		MinEntropy:  3.5,
		Description: "OpenAI project API key detected.",
		Remediation: "Revoke at platform.openai.com. Use secrets management tools.",
	},
	{
		ID:          "SECRET-STRIPE-001",
		Name:        "Stripe Secret Key",
		Regex:       regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24}`),
		Severity:    "CRITICAL",
		CVSSScore:   9.5,
		MinEntropy:  3.5,
		Description: "Stripe live secret key detected. Allows full access including charges.",
		Remediation: "Rotate key immediately in Stripe Dashboard.",
	},
	{
		ID:          "SECRET-STRIPE-002",
		Name:        "Stripe Publishable Key",
		Regex:       regexp.MustCompile(`pk_live_[0-9a-zA-Z]{24}`),
		Severity:    "MEDIUM",
		CVSSScore:   4.3,
		Description: "Stripe live publishable key detected.",
		Remediation: "Review whether production keys need to be in the image.",
	},
	{
		ID:          "SECRET-GITHUB-001",
		Name:        "GitHub Personal Access Token",
		Regex:       regexp.MustCompile(`ghp_[a-zA-Z0-9]{36}`),
		Severity:    "HIGH",
		CVSSScore:   8.0,
		MinEntropy:  3.5,
		Description: "GitHub Personal Access Token detected.",
		Remediation: "Revoke at github.com/settings/tokens.",
	},
	{
		ID:          "SECRET-GITHUB-002",
		Name:        "GitHub OAuth Token",
		Regex:       regexp.MustCompile(`gho_[a-zA-Z0-9]{36}`),
		Severity:    "HIGH",
		CVSSScore:   7.5,
		MinEntropy:  3.5,
		Description: "GitHub OAuth access token detected.",
		Remediation: "Revoke and regenerate. Use fine-grained tokens with minimal scope.",
	},
	{
		ID:          "SECRET-GITHUB-003",
		Name:        "GitHub Actions Token",
		Regex:       regexp.MustCompile(`ghs_[a-zA-Z0-9]{36}`),
		Severity:    "HIGH",
		CVSSScore:   7.5,
		MinEntropy:  3.5,
		Description: "GitHub Actions secret token detected in image.",
		Remediation: "GitHub Actions tokens should never be embedded in images.",
	},
	{
		ID:          "SECRET-SLACK-001",
		Name:        "Slack Bot Token",
		Regex:       regexp.MustCompile(`xoxb-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24}`),
		Severity:    "HIGH",
		CVSSScore:   7.5,
		Description: "Slack bot token detected.",
		Remediation: "Rotate token in Slack API dashboard.",
	},
	{
		ID:          "SECRET-SLACK-002",
		Name:        "Slack Webhook URL",
		Regex:       regexp.MustCompile(`https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+`),
		Severity:    "MEDIUM",
		CVSSScore:   5.3,
		Description: "Slack incoming webhook URL detected.",
		Remediation: "Regenerate the webhook in Slack.",
	},
	{
		ID:          "SECRET-GCP-001",
		Name:        "Google Cloud Service Account Key",
		Regex:       regexp.MustCompile(`-----BEGIN RSA PRIVATE KEY-----|"type":\s*"service_account"`),
		Severity:    "CRITICAL",
		CVSSScore:   9.0,
		Description: "Google Cloud service account credentials detected.",
		Remediation: "Revoke in GCP console. Use Workload Identity instead.",
	},
	{
		ID:          "SECRET-AZURE-001",
		Name:        "Azure Storage Account Key",
		Regex:       regexp.MustCompile(`(?i)(AccountKey|storageAccountKey)[=:\s]+[A-Za-z0-9/+]{88}==`),
		Severity:    "CRITICAL",
		CVSSScore:   9.0,
		Description: "Azure Storage Account key detected.",
		Remediation: "Rotate key in Azure portal. Use Managed Identities instead.",
	},
	{
		ID:          "SECRET-PRIVATE-KEY-001",
		Name:        "RSA/EC Private Key",
		Regex:       regexp.MustCompile(`-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY( BLOCK)?-----`),
		Severity:    "CRITICAL",
		CVSSScore:   9.0,
		Description: "Private cryptographic key detected. Could allow authentication bypass.",
		Remediation: "Remove private keys from images. Mount at runtime or use secrets management.",
	},
	{
		ID:          "SECRET-POSTGRES-001",
		Name:        "PostgreSQL Connection String with Password",
		Regex:       regexp.MustCompile(`postgres(?:ql)?://[a-zA-Z0-9_-]+:[^@\s"']{3,}@`),
		Severity:    "HIGH",
		CVSSScore:   8.0,
		Description: "PostgreSQL connection string with embedded password detected.",
		Remediation: "Use environment variables or secrets management for database credentials.",
	},
	{
		ID:          "SECRET-MYSQL-001",
		Name:        "MySQL Connection String with Password",
		Regex:       regexp.MustCompile(`mysql://[a-zA-Z0-9_-]+:[^@\s"']{3,}@`),
		Severity:    "HIGH",
		CVSSScore:   8.0,
		Description: "MySQL connection string with embedded password detected.",
		Remediation: "Inject database credentials at runtime, not in the image.",
	},
	{
		ID:          "SECRET-JWT-001",
		Name:        "JWT Secret / Signing Key",
		Regex:       regexp.MustCompile(`(?i)(jwt[_-]?secret|jwt[_-]?key|signing[_-]?secret)[=:\s"']+[a-zA-Z0-9+/=_-]{16,}`),
		Severity:    "HIGH",
		CVSSScore:   7.8,
		Description: "JWT signing secret detected. Allows forging arbitrary JWT tokens.",
		Remediation: "Rotate the secret and inject via runtime secrets management.",
	},
	{
		ID:          "SECRET-SENDGRID-001",
		Name:        "SendGrid API Key",
		Regex:       regexp.MustCompile(`SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}`),
		Severity:    "HIGH",
		CVSSScore:   7.5,
		MinEntropy:  3.5,
		Description: "SendGrid API key detected.",
		Remediation: "Rotate the key at app.sendgrid.com.",
	},
	{
		ID:          "SECRET-TWILIO-001",
		Name:        "Twilio Auth Token",
		Regex:       regexp.MustCompile(`(?i)twilio.{0,20}(?:auth[_-]?token|token).{0,10}[=:]['"']?[a-f0-9]{32}`),
		Severity:    "HIGH",
		CVSSScore:   7.5,
		Description: "Twilio auth token detected.",
		Remediation: "Rotate token in Twilio console.",
	},
	{
		ID:          "SECRET-DOCKER-001",
		Name:        "Docker Registry Credentials",
		Regex:       regexp.MustCompile(`(?i)(?:docker[_-]?password|registry[_-]?password)[=:\s"']+\S{8,}`),
		Severity:    "HIGH",
		CVSSScore:   7.8,
		Description: "Docker registry credentials detected in image layers.",
		Remediation: "Use credential helpers or BuildKit secrets.",
	},
	{
		ID:          "SECRET-GENERIC-001",
		Name:        "High-Entropy Generic API Key",
		Regex:       regexp.MustCompile(`(?i)(?:api[_-]?key|api[_-]?secret|auth[_-]?token|access[_-]?token)[=:\s"']+([a-zA-Z0-9+/=_-]{32,})`),
		Severity:    "MEDIUM",
		CVSSScore:   5.5,
		MinEntropy:  3.8, // only fire if value is actually high-entropy
		EntropyCapture: 1,
		Description: "Generic API key or token detected with high entropy.",
		Remediation: "Review and rotate. Inject via Kubernetes secrets or Vault.",
	},
}

// Scan checks all image layers for secrets
func Scan(img v1.Image) ([]report.Finding, error) {
	return scanFiles(img)
}

func scanFiles(img v1.Image) ([]report.Finding, error) {
	var findings []report.Finding

	files, err := registry.ExtractAllFiles(img, func(path string) bool {
		return !shouldSkipPath(path)
	})
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}

	for filePath, content := range files {
		// Skip binary files — check for null bytes in first 8KB
		if isBinary(content) {
			continue
		}

		lines := strings.Split(string(content), "\n")
		for lineNum, line := range lines {
			// Skip very long lines (minified JS, base64 blobs) — too noisy
			if len(line) > 2000 {
				continue
			}
			for _, pattern := range patterns {
				if !pattern.Regex.MatchString(line) {
					continue
				}

				// Extract the value to entropy-check
				matchValue := pattern.Regex.FindString(line)
				checkValue := matchValue
				if pattern.EntropyCapture > 0 {
					subs := pattern.Regex.FindStringSubmatch(line)
					if len(subs) > pattern.EntropyCapture {
						checkValue = subs[pattern.EntropyCapture]
					}
				}

				// Entropy gate — reject low-entropy matches (binary noise, placeholder text)
				if pattern.MinEntropy > 0 && shannonEntropy(checkValue) < pattern.MinEntropy {
					continue
				}

				dedupeKey := fmt.Sprintf("%s:%s:%d", pattern.ID, filePath, lineNum/5)
				if seen[dedupeKey] {
					continue
				}
				seen[dedupeKey] = true

				findings = append(findings, report.Finding{
					ID:          pattern.ID,
					Type:        report.FindingTypeSecret,
					Severity:    pattern.Severity,
					CVSSScore:   pattern.CVSSScore,
					Title:       pattern.Name,
					Description: pattern.Description,
					Remediation: pattern.Remediation,
					Location:    fmt.Sprintf("%s (line ~%d)", filePath, lineNum+1),
					Extra: map[string]string{
						"matched_value": redactSecret(matchValue),
						"entropy":       fmt.Sprintf("%.2f", shannonEntropy(checkValue)),
					},
					Tags: []string{"secret", "credential"},
				})
			}
		}
	}

	return findings, nil
}

// isBinary returns true if the content appears to be a binary file.
// Checks the first 8KB for null bytes — the most reliable binary indicator.
func isBinary(data []byte) bool {
	check := data
	if len(check) > 8192 {
		check = check[:8192]
	}
	return bytes.IndexByte(check, 0) != -1
}

// shouldSkipPath returns true for paths that are noisy or produce no signal
func shouldSkipPath(path string) bool {
	skipPrefixes := []string{
		"/proc/", "/sys/", "/dev/", "/run/",
		"/usr/share/doc/", "/usr/share/man/",
		"/usr/lib/locale/", "/usr/share/locale/",
		"/usr/share/zoneinfo/",
		"/var/cache/",
	}
	for _, prefix := range skipPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}

	skipContains := []string{".git/", "node_modules/", "__pycache__/"}
	for _, s := range skipContains {
		if strings.Contains(path, s) {
			return true
		}
	}

	// Skip known binary-only extensions even before null-byte check
	skipExts := []string{
		".so", ".a", ".o", ".pyc", ".class", ".jar", ".war",
		".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
		".gz", ".bz2", ".xz", ".zst", ".zip", ".tar",
		".woff", ".woff2", ".ttf", ".eot",
		".pdf", ".mo",   // compiled gettext
	}
	lower := strings.ToLower(path)
	for _, ext := range skipExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}

	return false
}

// redactSecret replaces the middle of a secret with asterisks
func redactSecret(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	visible := 4
	if len(s) > 20 {
		visible = 6
	}
	return s[:visible] + strings.Repeat("*", len(s)-visible*2) + s[len(s)-visible:]
}

// shannonEntropy computes the Shannon entropy of a string (bits per character)
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[rune]int{}
	for _, c := range s {
		freq[c]++
	}
	entropy := 0.0
	l := float64(len(s))
	for _, count := range freq {
		p := float64(count) / l
		entropy -= p * math.Log2(p)
	}
	return entropy
}
