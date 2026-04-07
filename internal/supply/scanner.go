package supply

import (
	"fmt"
	"regexp"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/dockerscanner/internal/registry"
	"github.com/dockerscanner/internal/report"
)

// Scan performs supply chain attack detection on an image
func Scan(img v1.Image, manifest *registry.ImageManifest) ([]report.Finding, error) {
	var findings []report.Finding

	// Check for known cryptominer binaries
	minerFindings, err := detectCryptominers(img)
	if err == nil {
		findings = append(findings, minerFindings...)
	}

	// Check for suspicious package names (typosquatting)
	typoFindings := detectTyposquatting(img)
	findings = append(findings, typoFindings...)

	// Check for malicious npm/pip packages
	malPkgFindings, err := detectMaliciousPackages(img)
	if err == nil {
		findings = append(findings, malPkgFindings...)
	}

	// Check for backdoor indicators
	backdoorFindings := detectBackdoors(img, manifest)
	findings = append(findings, backdoorFindings...)

	// Check for suspicious network activity indicators
	netFindings := detectSuspiciousNetworking(img, manifest)
	findings = append(findings, netFindings...)

	// Check for layer poisoning indicators
	layerFindings := checkLayerIntegrity(manifest)
	findings = append(findings, layerFindings...)

	return findings, nil
}

// =========================================================================
// Cryptominer Detection
// =========================================================================

var cryptominerBinaries = []string{
	"xmrig", "xmr-stak", "minerd", "cpuminer", "cpuminer-multi",
	"ethminer", "claymore", "lolminer", "nbminer", "phoenixminer",
	"t-rex", "gminer", "nanominer", "cgminer", "bfgminer",
	"nicehash", "cryptonight", "stratum", "monero", "xmr",
	"mining", "miner.sh", "mine.sh", ".xmrig",
}

var cryptominerPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(stratum\+tcp|stratum\+ssl)://`),
	regexp.MustCompile(`(?i)(xmr|monero|ethereum|bitcoin)\s*(mine|pool|wallet|address)`),
	regexp.MustCompile(`(?i)(pool\.minexmr|pool\.supportxmr|c3pool|hashvault|nanopool|ethermine)\.`),
	regexp.MustCompile(`[13][a-km-zA-HJ-NP-Z1-9]{25,34}`), // Bitcoin address pattern
	regexp.MustCompile(`4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}`), // Monero address pattern
}

func detectCryptominers(img v1.Image) ([]report.Finding, error) {
	var findings []report.Finding

	// Check for miner binary names in filesystem
	files, err := registry.ExtractAllFiles(img, func(path string) bool {
		return registry.IsExecutable(path)
	})
	if err == nil {
		for path := range files {
			base := strings.ToLower(path)
			for _, miner := range cryptominerBinaries {
				if strings.Contains(base, miner) {
					findings = append(findings, report.Finding{
						ID:          "SUPPLY-MINER-001",
						Type:        report.FindingTypeMalware,
						Severity:    "CRITICAL",
						CVSSScore:   9.8,
						Title:       "Cryptominer Binary Detected",
						Description: fmt.Sprintf("Known cryptomining binary '%s' found at %s. This image likely contains malware.", miner, path),
						Remediation: "Do NOT run this image. Investigate the Dockerfile and build pipeline for compromise.",
						Location:    path,
						Tags:        []string{"malware", "cryptominer", "supply-chain"},
						References:  []string{"https://attack.mitre.org/techniques/T1496/"},
					})
					break
				}
			}
		}
	}

	// Check script contents for mining pool connections
	scripts, err := registry.ExtractAllFiles(img, func(path string) bool {
		ext := strings.ToLower(path)
		return strings.HasSuffix(ext, ".sh") ||
			strings.HasSuffix(ext, ".py") ||
			strings.HasSuffix(ext, ".js")
	})
	if err == nil {
		for path, content := range scripts {
			for _, pattern := range cryptominerPatterns {
				if pattern.Match(content) {
					findings = append(findings, report.Finding{
						ID:          "SUPPLY-MINER-002",
						Type:        report.FindingTypeMalware,
						Severity:    "CRITICAL",
						CVSSScore:   9.5,
						Title:       "Cryptomining Pool Connection Detected",
						Description: fmt.Sprintf("Script at %s contains mining pool connection strings.", path),
						Remediation: "Investigate build pipeline. This indicates a supply chain compromise.",
						Location:    path,
						Tags:        []string{"malware", "cryptominer", "supply-chain"},
					})
					break
				}
			}
		}
	}

	return findings, nil
}

// =========================================================================
// Typosquatting Detection
// =========================================================================

// Known legitimate packages and their common typosquats
var typosquattedPackages = map[string]string{
	// npm typosquats
	"crossenv":       "cross-env",
	"event-stream-dm": "event-stream",
	"lodash.utils":   "lodash",
	"babel-cli-v2":   "babel-cli",
	"reqests":        "requests",
	"python-dateutil2": "python-dateutil",
	"colourama":      "colorama",
	"urllib4":        "urllib3",
	"mongose":        "mongoose",
	"expres":         "express",
	"django":         "django",
	"flaks":          "flask",
	"pydantic2":      "pydantic",
	// pip typosquats
	"setup-tools":    "setuptools",
	"python-mysql":   "mysql-connector-python",
	"crypto-py":      "cryptography",
	"open-ai":        "openai",
	"open_ai":        "openai",
	"openai-api":     "openai",
}

func detectTyposquatting(img v1.Image) []report.Finding {
	var findings []report.Finding

	pkgs, err := registry.GetInstalledPackages(img)
	if err != nil {
		return nil
	}

	for _, pkg := range pkgs {
		if legit, ok := typosquattedPackages[strings.ToLower(pkg.Name)]; ok {
			findings = append(findings, report.Finding{
				ID:          "SUPPLY-TYPO-001",
				Type:        report.FindingTypeSupplyChain,
				Severity:    "HIGH",
				CVSSScore:   8.0,
				Title:       fmt.Sprintf("Possible Typosquatted Package: %s", pkg.Name),
				Description: fmt.Sprintf("Package '%s' closely resembles the legitimate '%s'. Typosquatted packages often contain malware.", pkg.Name, legit),
				Remediation: fmt.Sprintf("Verify package is correct. Consider replacing with '%s'. Audit build scripts.", legit),
				Location:    fmt.Sprintf("Package: %s@%s", pkg.Name, pkg.Version),
				Tags:        []string{"typosquatting", "supply-chain"},
				References:  []string{"https://owasp.org/www-project-top-ten/"},
			})
		}
	}

	return findings
}

// =========================================================================
// Malicious Package Detection
// =========================================================================

// Known malicious package signatures (name + indicators)
var knownMaliciousPackages = []struct {
	Name    string
	Version string
	Reason  string
}{
	{"event-stream", "3.3.6", "Contained malicious code targeting bitcoin wallets (CVE-2018-16984)"},
	{"flatmap-stream", "0.1.1", "Malicious dependency injected via event-stream supply chain attack"},
	{"rc", "1.2.9-9", "Contains backdoor via obfuscated code"},
	{"colors", "1.4.44-liberty-2", "Protest code causing infinite loop (intentional sabotage)"},
	{"faker", "6.6.6", "Intentionally broken by maintainer in protest"},
	{"node-ipc", "10.1.1", "Contains geopolitical malware targeting Ukraine"},
	{"ua-parser-js", "0.7.29", "Supply chain attack injecting crypto miners"},
	{"coa", "2.0.3", "Supply chain attack via npm account hijack"},
	{"netmask", "1.0.6", "SSRF vulnerability enabling cloud metadata access"},
}

func detectMaliciousPackages(img v1.Image) ([]report.Finding, error) {
	var findings []report.Finding

	pkgs, err := registry.GetInstalledPackages(img)
	if err != nil {
		return nil, err
	}

	pkgIndex := map[string]registry.Package{}
	for _, p := range pkgs {
		pkgIndex[strings.ToLower(p.Name)] = p
	}

	for _, bad := range knownMaliciousPackages {
		if pkg, found := pkgIndex[strings.ToLower(bad.Name)]; found {
			if bad.Version == "" || pkg.Version == bad.Version {
				findings = append(findings, report.Finding{
					ID:          fmt.Sprintf("SUPPLY-MALKG-%s", strings.ToUpper(bad.Name)),
					Type:        report.FindingTypeSupplyChain,
					Severity:    "CRITICAL",
					CVSSScore:   9.8,
					Title:       fmt.Sprintf("Known Malicious Package: %s", bad.Name),
					Description: bad.Reason,
					Remediation: fmt.Sprintf("Remove %s@%s immediately. Audit all build artifacts.", pkg.Name, pkg.Version),
					Location:    fmt.Sprintf("Package: %s@%s", pkg.Name, pkg.Version),
					Tags:        []string{"malware", "supply-chain", "package"},
				})
			}
		}
	}

	return findings, nil
}

// =========================================================================
// Backdoor Detection
// =========================================================================

var backdoorPatterns = []struct {
	ID      string
	Pattern *regexp.Regexp
	Title   string
	Desc    string
	Sev     string
	Score   float64
}{
	{
		ID:    "SUPPLY-BACK-001",
		Pattern: regexp.MustCompile(`(?i)(nc|netcat|ncat)\s+(-e|--exec|--sh-exec)`),
		Title:  "Netcat Reverse Shell",
		Desc:   "Reverse shell command using netcat detected. This is a common backdoor technique.",
		Sev:   "CRITICAL", Score: 9.8,
	},
	{
		ID:    "SUPPLY-BACK-002",
		Pattern: regexp.MustCompile(`(?i)bash\s+-i\s+>&?\s*/dev/(tcp|udp)/`),
		Title:  "Bash Reverse Shell",
		Desc:   "Bash reverse shell pattern detected. Commonly used to establish backdoor access.",
		Sev:   "CRITICAL", Score: 9.8,
	},
	{
		ID:    "SUPPLY-BACK-003",
		Pattern: regexp.MustCompile(`(?i)(python|python3|perl|ruby)\s+-c\s+['"].*socket.*connect`),
		Title:  "Script-based Reverse Shell",
		Desc:   "Script-based reverse shell detected using Python/Perl/Ruby.",
		Sev:   "CRITICAL", Score: 9.8,
	},
	{
		ID:    "SUPPLY-BACK-004",
		Pattern: regexp.MustCompile(`(?i)curl\s+.*\s*\|\s*(bash|sh|python|perl)`),
		Title:  "Remote Script Execution",
		Desc:   "Pattern of downloading and executing remote scripts (curl | bash). High supply chain risk.",
		Sev:   "HIGH", Score: 8.5,
	},
	{
		ID:    "SUPPLY-BACK-005",
		Pattern: regexp.MustCompile(`(?i)wget\s+.*\s*-O-\s*\|\s*(bash|sh)`),
		Title:  "Remote Script Execution (wget)",
		Desc:   "wget piped to shell execution. This technique is used in supply chain attacks.",
		Sev:   "HIGH", Score: 8.0,
	},
	{
		ID:    "SUPPLY-BACK-006",
		Pattern: regexp.MustCompile(`(?i)(chmod\s+[0-7]*[67][0-7]\s+/etc/passwd|chown\s+root\s+/etc/shadow)`),
		Title:  "Suspicious Permission Change on System Files",
		Desc:   "Suspicious permission changes on sensitive system files detected.",
		Sev:   "HIGH", Score: 8.0,
	},
	{
		ID:    "SUPPLY-BACK-007",
		Pattern: regexp.MustCompile(`(?i)useradd.*-o.*-u\s*0|adduser.*uid\s*0`),
		Title:  "Backdoor Root User Creation",
		Desc:   "Attempt to create a user with UID 0 (root equivalent) detected.",
		Sev:   "CRITICAL", Score: 9.5,
	},
}

func detectBackdoors(img v1.Image, manifest *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check Dockerfile-equivalent layer commands
	for _, layer := range manifest.Layers {
		cmd := layer.CreatedBy
		for _, bp := range backdoorPatterns {
			if bp.Pattern.MatchString(cmd) {
				findings = append(findings, report.Finding{
					ID:          bp.ID,
					Type:        report.FindingTypeSupplyChain,
					Severity:    bp.Sev,
					CVSSScore:   bp.Score,
					Title:       bp.Title,
					Description: bp.Desc,
					Remediation: "Investigate image build pipeline. Do not run this image in production.",
					Location:    fmt.Sprintf("Layer: %s", truncate(cmd, 80)),
					Tags:        []string{"backdoor", "supply-chain"},
				})
			}
		}
	}

	// Check scripts
	scripts, err := registry.ExtractAllFiles(img, func(path string) bool {
		return strings.HasSuffix(path, ".sh") || strings.HasSuffix(path, ".bash")
	})
	if err == nil {
		for path, content := range scripts {
			for _, bp := range backdoorPatterns {
				if bp.Pattern.Match(content) {
					findings = append(findings, report.Finding{
						ID:          bp.ID,
						Type:        report.FindingTypeSupplyChain,
						Severity:    bp.Sev,
						CVSSScore:   bp.Score,
						Title:       bp.Title + " (in script)",
						Description: bp.Desc,
						Remediation: "Review and remove the suspicious script. Audit the build pipeline.",
						Location:    path,
						Tags:        []string{"backdoor", "supply-chain"},
					})
					break
				}
			}
		}
	}

	return findings
}

// =========================================================================
// Suspicious Networking
// =========================================================================

func detectSuspiciousNetworking(img v1.Image, manifest *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check for suspicious environment variables with known C2 patterns
	envMap := registry.GetEnvironmentVariables(manifest)
	c2Patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)(c2|c&c|command.control|beacon|callback)[_-]?(host|url|server|addr)`),
		regexp.MustCompile(`(?i)(exfil|exfiltrate|steal|harvest)[_-]?(host|url|endpoint)`),
	}
	for key, val := range envMap {
		combined := key + "=" + val
		for _, p := range c2Patterns {
			if p.MatchString(combined) {
				findings = append(findings, report.Finding{
					ID:          "SUPPLY-NET-001",
					Type:        report.FindingTypeSupplyChain,
					Severity:    "HIGH",
					CVSSScore:   8.5,
					Title:       "Suspicious C2 Environment Variable",
					Description: fmt.Sprintf("Environment variable '%s' matches command-and-control naming patterns.", key),
					Remediation: "Investigate the purpose of this variable. This may indicate malware.",
					Location:    fmt.Sprintf("ENV: %s", key),
					Tags:        []string{"c2", "malware", "supply-chain"},
				})
			}
		}
	}

	return findings
}

// =========================================================================
// Layer Integrity
// =========================================================================

func checkLayerIntegrity(manifest *registry.ImageManifest) []report.Finding {
	var findings []report.Finding

	// Check for suspicious layer commands
	suspiciousLayerPatterns := []struct {
		Pattern *regexp.Regexp
		ID      string
		Title   string
		Desc    string
		Sev     string
		Score   float64
	}{
		{
			Pattern: regexp.MustCompile(`(?i)rm\s+-rf?\s+(/|/etc|/var|/usr)\s*$`),
			ID: "SUPPLY-LAYER-001", Sev: "HIGH", Score: 7.5,
			Title: "Suspicious System Directory Deletion",
			Desc:  "Layer deletes critical system directories. Could indicate sabotage or evidence destruction.",
		},
		{
			Pattern: regexp.MustCompile(`(?i)echo\s+.{20,}\s*>>\s*/etc/(crontab|cron\.d|rc\.local|profile|bashrc|passwd|shadow)`),
			ID: "SUPPLY-LAYER-002", Sev: "CRITICAL", Score: 9.0,
			Title: "Persistence Mechanism via System File Modification",
			Desc:  "Layer modifies system files used for persistence (crontab, rc.local, etc.).",
		},
		{
			Pattern: regexp.MustCompile(`(?i)(iptables|nftables)\s+.*(ACCEPT|DROP|FORWARD)`),
			ID: "SUPPLY-LAYER-003", Sev: "MEDIUM", Score: 5.5,
			Title: "Firewall Rule Modification",
			Desc:  "Layer modifies firewall rules. Verify this is expected for your application.",
		},
	}

	for _, layer := range manifest.Layers {
		cmd := layer.CreatedBy
		for _, sp := range suspiciousLayerPatterns {
			if sp.Pattern.MatchString(cmd) {
				findings = append(findings, report.Finding{
					ID:          sp.ID,
					Type:        report.FindingTypeSupplyChain,
					Severity:    sp.Sev,
					CVSSScore:   sp.Score,
					Title:       sp.Title,
					Description: sp.Desc,
					Remediation: "Audit the Dockerfile layer carefully. Remove if not required.",
					Location:    fmt.Sprintf("Layer: %s", truncate(cmd, 100)),
					Tags:        []string{"layer", "supply-chain"},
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
