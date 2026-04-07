package cmd

import (
	"fmt"

	"github.com/dockerscanner/pkg/color"
	"github.com/spf13/cobra"
)

var listCmd = &cobra.Command{
	Use:   "list-rules",
	Short: "List all built-in security rules",
	Run: func(cmd *cobra.Command, args []string) {
		printRuleTable()
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}

type rule struct {
	id       string
	category string
	severity string
	title    string
}

var allRules = []rule{
	// CVE
	{"CVE-OSV-*",       "CVE",          "VARIES",   "Package CVEs via OSV.dev batch API"},
	{"CVE-2021-44228",  "CVE",          "CRITICAL", "Log4Shell - Remote Code Execution in Log4j"},
	{"CVE-2022-0847",   "CVE",          "HIGH",     "Dirty Pipe - Linux kernel privilege escalation"},
	{"CVE-2023-44487",  "CVE",          "HIGH",     "HTTP/2 Rapid Reset Attack (DoS)"},
	{"CVE-2023-38408",  "CVE",          "CRITICAL", "OpenSSH ssh-agent Remote Code Execution"},
	{"CVE-2024-3094",   "CVE",          "CRITICAL", "XZ Utils Backdoor (Supply Chain Attack)"},
	{"CVE-2022-0778",   "CVE",          "HIGH",     "OpenSSL BN_mod_sqrt Infinite Loop"},
	{"CVE-2022-2274",   "CVE",          "CRITICAL", "OpenSSL RSA Heap Corruption RCE"},
	{"CVE-2023-38545",  "CVE",          "CRITICAL", "curl SOCKS5 Heap Buffer Overflow"},
	{"CVE-2023-24329",  "CVE",          "HIGH",     "Python urllib.parse Blocklist Bypass"},

	// Secrets
	{"SECRET-AWS-001",     "SECRETS",   "CRITICAL", "AWS Access Key ID (AKIA...)"},
	{"SECRET-AWS-002",     "SECRETS",   "CRITICAL", "AWS Secret Access Key"},
	{"SECRET-OPENAI-001",  "SECRETS",   "HIGH",     "OpenAI API Key (sk-...T3BlbkFJ...)"},
	{"SECRET-OPENAI-002",  "SECRETS",   "HIGH",     "OpenAI Project API Key (sk-proj-...)"},
	{"SECRET-STRIPE-001",  "SECRETS",   "CRITICAL", "Stripe Live Secret Key (sk_live_...)"},
	{"SECRET-STRIPE-002",  "SECRETS",   "MEDIUM",   "Stripe Live Publishable Key (pk_live_...)"},
	{"SECRET-GITHUB-001",  "SECRETS",   "HIGH",     "GitHub Personal Access Token (ghp_...)"},
	{"SECRET-GITHUB-002",  "SECRETS",   "HIGH",     "GitHub OAuth Token (gho_...)"},
	{"SECRET-GITHUB-003",  "SECRETS",   "HIGH",     "GitHub Actions Token (ghs_...)"},
	{"SECRET-SLACK-001",   "SECRETS",   "HIGH",     "Slack Bot Token (xoxb-...)"},
	{"SECRET-SLACK-002",   "SECRETS",   "MEDIUM",   "Slack Incoming Webhook URL"},
	{"SECRET-GCP-001",     "SECRETS",   "CRITICAL", "Google Cloud Service Account Key"},
	{"SECRET-AZURE-001",   "SECRETS",   "CRITICAL", "Azure Storage Account Key"},
	{"SECRET-PRIVATE-KEY-001", "SECRETS", "CRITICAL", "RSA/EC/OpenSSH Private Key"},
	{"SECRET-POSTGRES-001","SECRETS",   "HIGH",     "PostgreSQL Connection String with Password"},
	{"SECRET-MYSQL-001",   "SECRETS",   "HIGH",     "MySQL Connection String with Password"},
	{"SECRET-JWT-001",     "SECRETS",   "HIGH",     "JWT Signing Secret"},
	{"SECRET-SENDGRID-001","SECRETS",   "HIGH",     "SendGrid API Key (SG....)"},
	{"SECRET-TWILIO-001",  "SECRETS",   "HIGH",     "Twilio Auth Token"},
	{"SECRET-DOCKER-001",  "SECRETS",   "HIGH",     "Docker Registry Credentials in ENV"},
	{"SECRET-GENERIC-001", "SECRETS",   "MEDIUM",   "Generic API Key / Token Pattern"},

	// Supply Chain
	{"SUPPLY-MINER-001",   "SUPPLY",    "CRITICAL", "Known Cryptominer Binary (xmrig, minerd, etc.)"},
	{"SUPPLY-MINER-002",   "SUPPLY",    "CRITICAL", "Cryptomining Pool Connection in Script"},
	{"SUPPLY-TYPO-001",    "SUPPLY",    "HIGH",     "Typosquatted Package Name Detected"},
	{"SUPPLY-MALKG-*",     "SUPPLY",    "CRITICAL", "Known Malicious Package (event-stream, node-ipc, etc.)"},
	{"SUPPLY-BACK-001",    "SUPPLY",    "CRITICAL", "Netcat Reverse Shell (nc -e)"},
	{"SUPPLY-BACK-002",    "SUPPLY",    "CRITICAL", "Bash Reverse Shell (/dev/tcp)"},
	{"SUPPLY-BACK-003",    "SUPPLY",    "CRITICAL", "Script-based Reverse Shell (python/perl/ruby)"},
	{"SUPPLY-BACK-004",    "SUPPLY",    "HIGH",     "Remote Script Execution (curl | bash)"},
	{"SUPPLY-BACK-005",    "SUPPLY",    "HIGH",     "Remote Script Execution (wget | sh)"},
	{"SUPPLY-BACK-006",    "SUPPLY",    "HIGH",     "Suspicious Permission Change on /etc/passwd"},
	{"SUPPLY-BACK-007",    "SUPPLY",    "CRITICAL", "Backdoor Root User Creation (UID 0)"},
	{"SUPPLY-NET-001",     "SUPPLY",    "HIGH",     "Suspicious C2/Exfil Environment Variable"},
	{"SUPPLY-LAYER-001",   "SUPPLY",    "HIGH",     "Suspicious System Directory Deletion"},
	{"SUPPLY-LAYER-002",   "SUPPLY",    "CRITICAL", "Persistence via crontab/rc.local Modification"},
	{"SUPPLY-LAYER-003",   "SUPPLY",    "MEDIUM",   "Unexpected Firewall Rule Modification"},

	// CIS Benchmarks
	{"CIS-DI-0001", "CIS", "HIGH",   "CIS 4.1: Container runs as root (no USER set)"},
	{"CIS-DI-0005", "CIS", "MEDIUM", "CIS 4.5: Image not signed (no cosign/notary metadata)"},
	{"CIS-DI-0006", "CIS", "MEDIUM", "CIS 4.2: Base image not pinned to digest"},
	{"CIS-DI-0007", "CIS", "LOW",    "CIS 4.3: Unnecessary tool installed (curl, wget, nc...)"},
	{"CIS-DI-0009", "CIS", "LOW",    "CIS 4.6: No HEALTHCHECK defined"},
	{"CIS-DI-0010", "CIS", "LOW",    "CIS 4.7: apt-get update in separate layer (stale cache)"},
	{"CIS-DI-0011", "CIS", "MEDIUM", "CIS 4.8: SUID/SGID permissions set in layer"},
	{"CIS-DI-0012", "CIS", "LOW",    "CIS 4.9: ADD used for URL fetch"},
	{"CIS-DI-0013", "CIS", "HIGH",   "CIS 4.10: Secret/credential in ENV or ARG"},
	{"CIS-DI-0014", "CIS", "MEDIUM", "CIS 4.11: Package signature verification bypassed"},
	{"CIS-DI-0015", "CIS", "LOW",    "CIS 4.12: WORKDIR not set or set to /"},
	{"CIS-DI-0016", "CIS", "INFO",   "CIS 4.12: Service image missing EXPOSE documentation"},

	// Runtime
	{"RUNTIME-001",  "RUNTIME", "CRITICAL", "Image labeled to require privileged mode"},
	{"RUNTIME-002",  "RUNTIME", "VARIES",   "Sensitive volume mount (/, /proc, docker.sock, etc.)"},
	{"RUNTIME-003",  "RUNTIME", "HIGH",     "Host network mode configured"},
	{"RUNTIME-004",  "RUNTIME", "VARIES",   "Dangerous Linux capability (CAP_SYS_ADMIN, SYS_PTRACE...)"},
	{"RUNTIME-005",  "RUNTIME", "LOW",      "No memory limit annotations"},
	{"RUNTIME-006",  "RUNTIME", "LOW",      "No CPU limit annotations"},
	{"RUNTIME-007",  "RUNTIME", "MEDIUM",   "No seccomp profile configured"},
	{"RUNTIME-008",  "RUNTIME", "LOW",      "No AppArmor profile configured"},
	{"RUNTIME-009",  "RUNTIME", "MEDIUM",   "Read-only root filesystem not enforced"},
	{"RUNTIME-010",  "RUNTIME", "HIGH",     "SSH daemon (sshd) running in container"},
	{"RUNTIME-011",  "RUNTIME", "HIGH",     "SSH port 22 exposed"},
	{"RUNTIME-012",  "RUNTIME", "LOW",      "Service on privileged port (< 1024)"},
	{"RUNTIME-013",  "RUNTIME", "LOW",      "Debug tool installed (gdb, strace, valgrind...)"},
}

func printRuleTable() {
	fmt.Println()
	fmt.Printf("%s\n\n", color.Bold_("DockerScanner Built-in Rules"))

	categories := []struct{ id, label, icon string }{
		{"CVE",     "CVE Vulnerabilities",     "🔬"},
		{"SECRETS", "Secrets Detection",       "🔑"},
		{"SUPPLY",  "Supply Chain",            "⛓️ "},
		{"CIS",     "CIS Benchmark v1.6",      "📋"},
		{"RUNTIME", "Runtime Configuration",   "⚙️ "},
	}

	for _, cat := range categories {
		fmt.Printf("%s %s\n", cat.icon, color.Bold_(cat.label))
		fmt.Println(color.HorizontalRule())
		for _, r := range allRules {
			if r.category != cat.id {
				continue
			}
			badge := color.SeverityBadge(r.severity)
			fmt.Printf("  %-22s %s  %s\n",
				color.Cyan_(r.id),
				badge,
				color.Gray_(r.title))
		}
		fmt.Println()
	}

	fmt.Printf("Total: %s rules across 5 categories\n\n", color.Bold_(fmt.Sprintf("%d", len(allRules))))
}
