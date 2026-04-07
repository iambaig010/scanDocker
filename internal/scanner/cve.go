package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/dockerscanner/internal/cvss"
	"github.com/dockerscanner/internal/registry"
	"github.com/dockerscanner/internal/report"
)

// ScanCVEs performs CVE vulnerability scanning on an image
func ScanCVEs(img v1.Image, manifest *registry.ImageManifest) ([]report.Finding, error) {
	packages, err := registry.GetInstalledPackages(img)
	if err != nil || len(packages) == 0 {
		return checkBaseImageCVEs(manifest), nil
	}

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		allFindings []report.Finding
	)

	// Run Debian tracker + NVD pattern checks concurrently
	wg.Add(2)

	go func() {
		defer wg.Done()
		f, _ := queryDebianTracker(packages)
		mu.Lock()
		allFindings = append(allFindings, f...)
		mu.Unlock()
	}()

	go func() {
		defer wg.Done()
		f := queryNVDPatterns(packages, manifest)
		mu.Lock()
		allFindings = append(allFindings, f...)
		mu.Unlock()
	}()

	wg.Wait()

	// Deduplicate by CVE ID
	seen := map[string]bool{}
	var deduped []report.Finding
	for _, f := range allFindings {
		if !seen[f.ID] {
			seen[f.ID] = true
			deduped = append(deduped, f)
		}
	}

	return deduped, nil
}

// =========================================================================
// Debian Security Tracker — https://security-tracker.debian.org/tracker/data/json
// This is the same data source Trivy uses. Returns ALL CVEs including unfixed.
// =========================================================================

// debTracker is the top-level structure: map[packageName]map[CVE-ID]debVuln
type debTrackerData map[string]map[string]debVuln

type debVuln struct {
	Description string                `json:"description"`
	Scope       string                `json:"scope"`
	Releases    map[string]debRelease `json:"releases"`
}

type debRelease struct {
	Status       string `json:"status"`      // "resolved", "open", "undetermined"
	Repositories map[string]string `json:"repositories"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`     // "unimportant","low","medium","high","not yet assigned","end-of-life"
	NocDSA       string `json:"nodsa"`
	NocDSAReason string `json:"nodsa_reason"`
}

// debReleaseName is the Debian release codename in nginx:latest (Bookworm = Debian 12)
// We check bookworm first, then bullseye (11), then buster (10)
var debReleases = []string{"bookworm", "bullseye", "buster", "trixie"}

var (
	debTrackerOnce  sync.Once
	debTrackerCache debTrackerData
	debTrackerErr   error
)

func fetchDebianTracker() (debTrackerData, error) {
	debTrackerOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, "GET",
			"https://security-tracker.debian.org/tracker/data/json", nil)
		if err != nil {
			debTrackerErr = err
			return
		}
		req.Header.Set("User-Agent", "dockerscanner/1.0")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			debTrackerErr = err
			return
		}
		defer resp.Body.Close()

		// The file is ~10MB — read it with a limit
		body, err := io.ReadAll(io.LimitReader(resp.Body, 30*1024*1024))
		if err != nil {
			debTrackerErr = err
			return
		}

		var data debTrackerData
		if err := json.Unmarshal(body, &data); err != nil {
			debTrackerErr = fmt.Errorf("parse debian tracker: %w", err)
			return
		}
		debTrackerCache = data
	})
	return debTrackerCache, debTrackerErr
}

func queryDebianTracker(packages []registry.Package) ([]report.Finding, error) {
	tracker, err := fetchDebianTracker()
	if err != nil {
		// Fallback to OSV if tracker unavailable
		return queryOSVFallback(packages)
	}

	var findings []report.Finding

	for _, pkg := range packages {
		if pkg.Manager != "dpkg" && pkg.Manager != "apk" {
			continue
		}

		vulns, ok := tracker[pkg.Name]
		if !ok {
			continue
		}

		for cveID, vuln := range vulns {
			// Find the most relevant release entry
			var rel *debRelease
			for _, release := range debReleases {
				if r, ok := vuln.Releases[release]; ok {
					rel = &r
					break
				}
			}
			if rel == nil {
				continue
			}

			// Skip unimportant / not-yet-assigned
			urgency := strings.ToLower(strings.TrimSpace(rel.Urgency))
			if urgency == "unimportant" || urgency == "end-of-life" || urgency == "not yet assigned" {
				continue
			}

			// Skip if fixed (status == "resolved") — means current version is safe
			if rel.Status == "resolved" {
				continue
			}

			// Skip no-dsa (informational only, no security advisory needed)
			if rel.NocDSA != "" {
				continue
			}

			score := urgencyToScore(urgency)
			severity := cvss.ScoreToSeverity(score)

			description := vuln.Description
			if len(description) > 200 {
				description = description[:200] + "..."
			}

			remediation := fmt.Sprintf("Update %s", pkg.Name)
			if rel.FixedVersion != "" && rel.FixedVersion != "0" {
				remediation = fmt.Sprintf("Update %s to >= %s", pkg.Name, rel.FixedVersion)
			}

			findings = append(findings, report.Finding{
				ID:          cveID,
				Type:        report.FindingTypeCVE,
				Severity:    severity,
				CVSSScore:   score,
				Title:       fmt.Sprintf("Vulnerable package: %s %s", pkg.Name, pkg.Version),
				Description: description,
				Remediation: remediation,
				Location:    fmt.Sprintf("Package: %s@%s (dpkg)", pkg.Name, pkg.Version),
				References:  []string{fmt.Sprintf("https://security-tracker.debian.org/tracker/%s", cveID)},
				Tags:        []string{"cve", "debian", urgency},
			})
		}
	}

	return findings, nil
}

// =========================================================================
// OSV fallback (used when Debian tracker is unavailable)
// =========================================================================

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []osvQueryResult `json:"results"`
}

type osvQueryResult struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID               string                 `json:"id"`
	Summary          string                 `json:"summary"`
	Details          string                 `json:"details"`
	Aliases          []string               `json:"aliases"`
	Severity         []osvSeverity          `json:"severity"`
	Affected         []osvAffected          `json:"affected"`
	References       []osvRef               `json:"references"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package            osvPackage             `json:"package"`
	Ranges             []osvRange             `json:"ranges"`
	Versions           []string               `json:"versions"`
	EcosystemSpecific  map[string]interface{} `json:"ecosystem_specific"`
	DatabaseSpecific   map[string]interface{} `json:"database_specific"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type osvRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

func queryOSVFallback(packages []registry.Package) ([]report.Finding, error) {
	const batchSize = 500
	const timeout = 25 * time.Second

	type batch struct {
		pkgs    []registry.Package
		queries []osvQuery
	}
	var batches []batch
	var current batch
	for _, pkg := range packages {
		eco := managerToEcosystem(pkg.Manager)
		if eco == "" {
			continue
		}
		current.pkgs = append(current.pkgs, pkg)
		current.queries = append(current.queries, osvQuery{
			Package: osvPackage{Name: pkg.Name, Ecosystem: eco},
			Version: pkg.Version,
		})
		if len(current.queries) >= batchSize {
			batches = append(batches, current)
			current = batch{}
		}
	}
	if len(current.queries) > 0 {
		batches = append(batches, current)
	}

	type batchResult struct {
		batch    []registry.Package
		response *osvBatchResponse
	}

	results := make([]batchResult, len(batches))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	client := &http.Client{Timeout: 20 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	for i, b := range batches {
		wg.Add(1)
		go func(idx int, b batch) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			resp, err := doOSVRequest(ctx, client, b.queries)
			if err == nil {
				results[idx] = batchResult{batch: b.pkgs, response: resp}
			}
		}(i, b)
	}
	wg.Wait()

	var findings []report.Finding
	for _, r := range results {
		if r.response == nil {
			continue
		}
		for idx, result := range r.response.Results {
			if idx >= len(r.batch) {
				break
			}
			pkg := r.batch[idx]
			for _, vuln := range result.Vulns {
				findings = append(findings, osvVulnToFinding(vuln, pkg))
			}
		}
	}
	return findings, nil
}

func doOSVRequest(ctx context.Context, client *http.Client, queries []osvQuery) (*osvBatchResponse, error) {
	body, err := json.Marshal(osvBatchRequest{Queries: queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST",
		"https://api.osv.dev/v1/querybatch", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var osvResp osvBatchResponse
	if err := json.Unmarshal(respBody, &osvResp); err != nil {
		return nil, err
	}
	return &osvResp, nil
}

func osvVulnToFinding(vuln osvVuln, pkg registry.Package) report.Finding {
	id := vuln.ID
	for _, alias := range vuln.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			id = alias
			break
		}
	}

	score := 0.0
	vector := ""
	for _, s := range vuln.Severity {
		if s.Type == "CVSS_V3" || s.Type == "CVSS_V2" {
			if v := extractScoreFromVector(s.Score); v > 0 {
				score = v
				vector = s.Score
				break
			}
		}
	}
	if score == 0 {
		score = extractNestedScore(vuln.DatabaseSpecific)
	}
	if score == 0 {
		for _, key := range []string{"severity", "urgency"} {
			if val, ok := vuln.DatabaseSpecific[key]; ok {
				if f, ok2 := toFloat(val); ok2 && f > 0 {
					score = f
					break
				}
				if mapped := urgencyToScore(fmt.Sprint(val)); mapped > 0 {
					score = mapped
					break
				}
			}
		}
	}
	if score == 0 {
		for _, aff := range vuln.Affected {
			if v := extractNestedScore(aff.EcosystemSpecific); v > 0 {
				score = v
				break
			}
			if v := extractNestedScore(aff.DatabaseSpecific); v > 0 {
				score = v
				break
			}
		}
	}

	severity := cvss.ScoreToSeverity(score)

	fixVersion := ""
	for _, aff := range vuln.Affected {
		for _, r := range aff.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					fixVersion = e.Fixed
					break
				}
			}
		}
	}

	remediation := fmt.Sprintf("Update %s to a patched version", pkg.Name)
	if fixVersion != "" {
		remediation = fmt.Sprintf("Update %s to >= %s", pkg.Name, fixVersion)
	}

	refs := []string{}
	for _, r := range vuln.References {
		if r.Type == "ADVISORY" || r.Type == "WEB" {
			refs = append(refs, r.URL)
		}
	}
	if len(refs) > 3 {
		refs = refs[:3]
	}

	description := vuln.Summary
	if description == "" {
		description = vuln.Details
	}
	if len(description) > 200 {
		description = description[:200] + "..."
	}

	return report.Finding{
		ID:          id,
		Type:        report.FindingTypeCVE,
		Severity:    severity,
		CVSSScore:   score,
		CVSSVector:  vector,
		Title:       fmt.Sprintf("Vulnerable package: %s %s", pkg.Name, pkg.Version),
		Description: description,
		Remediation: remediation,
		Location:    fmt.Sprintf("Package: %s@%s (%s)", pkg.Name, pkg.Version, pkg.Manager),
		References:  refs,
		Tags:        []string{"cve", "package", pkg.Manager},
	}
}

// =========================================================================
// Known CVE pattern checks (static, always run)
// =========================================================================

type knownCVE struct {
	ID          string
	Severity    string
	Score       float64
	Title       string
	Description string
	Remediation string
	ImageMatch  string
	References  []string
}

var knownCVEs = []knownCVE{
	{
		ID: "CVE-2021-44228", Severity: "CRITICAL", Score: 10.0,
		Title:       "Log4Shell - Remote Code Execution in Log4j",
		Description: "Apache Log4j2 JNDI features allow remote code execution via attacker-controlled LDAP endpoints.",
		Remediation: "Upgrade log4j to >= 2.17.0 or set LOG4J_FORMAT_MSG_NO_LOOKUPS=true",
		ImageMatch:  "java",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
	},
	{
		ID: "CVE-2023-44487", Severity: "HIGH", Score: 7.5,
		Title:       "HTTP/2 Rapid Reset Attack (DoS)",
		Description: "HTTP/2 stream cancellation attack enables denial of service with minimal resources.",
		Remediation: "Update nginx to >= 1.25.3 or your HTTP server to latest patched version",
		ImageMatch:  "nginx",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-44487"},
	},
	{
		ID: "CVE-2024-3094", Severity: "CRITICAL", Score: 10.0,
		Title:       "XZ Utils Backdoor (Supply Chain Attack)",
		Description: "Malicious code in XZ Utils 5.6.0/5.6.1 creates a backdoor in sshd on affected systems.",
		Remediation: "Use base image with xz-utils <= 5.4.x or >= 5.6.2",
		ImageMatch:  "debian",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-3094"},
	},
}

func checkBaseImageCVEs(manifest *registry.ImageManifest) []report.Finding {
	var findings []report.Finding
	imageStr := strings.ToLower(manifest.Labels["org.opencontainers.image.base.name"])
	if imageStr == "" {
		for _, h := range manifest.Layers {
			imageStr += strings.ToLower(h.CreatedBy)
		}
	}
	for _, cve := range knownCVEs {
		if strings.Contains(imageStr, cve.ImageMatch) {
			findings = append(findings, report.Finding{
				ID: cve.ID, Type: report.FindingTypeCVE,
				Severity: cve.Severity, CVSSScore: cve.Score,
				Title:       cve.Title,
				Description: cve.Description + " (detected via base image pattern)",
				Remediation: cve.Remediation,
				Location:    "Base image",
				References:  cve.References,
				Tags:        []string{"cve", "base-image"},
			})
		}
	}
	return findings
}

func queryNVDPatterns(packages []registry.Package, manifest *registry.ImageManifest) []report.Finding {
	var findings []report.Finding
	pkgIndex := map[string]registry.Package{}
	for _, p := range packages {
		pkgIndex[strings.ToLower(p.Name)] = p
	}

	type vuln struct {
		pkg     string
		version string
		cve     knownCVE
	}

	knownPackageCVEs := []vuln{
		{"openssl", "3.0.0", knownCVE{
			ID: "CVE-2022-0778", Severity: "HIGH", Score: 7.5,
			Title:       "OpenSSL Infinite Loop DoS",
			Description: "BN_mod_sqrt() in OpenSSL can enter an infinite loop via malformed elliptic curve parameters.",
			Remediation: "Upgrade OpenSSL to >= 1.0.2zd, >= 1.1.1n, or >= 3.0.2",
			References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-0778"},
		}},
		{"curl", "7.88.0", knownCVE{
			ID: "CVE-2023-38545", Severity: "CRITICAL", Score: 9.8,
			Title:       "curl SOCKS5 heap buffer overflow",
			Description: "Heap buffer overflow in curl SOCKS5 proxy handshake allows remote code execution.",
			Remediation: "Upgrade curl to >= 8.4.0",
			References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-38545"},
		}},
	}

	for _, v := range knownPackageCVEs {
		if pkg, ok := pkgIndex[v.pkg]; ok {
			if versionLessThan(pkg.Version, v.version) {
				findings = append(findings, report.Finding{
					ID: v.cve.ID, Type: report.FindingTypeCVE,
					Severity: v.cve.Severity, CVSSScore: v.cve.Score,
					Title: v.cve.Title, Description: v.cve.Description,
					Remediation: v.cve.Remediation,
					Location:    fmt.Sprintf("Package: %s@%s (%s)", pkg.Name, pkg.Version, pkg.Manager),
					References:  v.cve.References,
					Tags:        []string{"cve", "package"},
				})
			}
		}
	}
	return findings
}

// =========================================================================
// Helpers
// =========================================================================

func managerToEcosystem(manager string) string {
	switch manager {
	case "dpkg":
		return "Debian"
	case "apk":
		return "Alpine"
	case "pip", "pip3":
		return "PyPI"
	case "npm":
		return "npm"
	case "gem":
		return "RubyGems"
	case "go":
		return "Go"
	default:
		return ""
	}
}

func urgencyToScore(s string) float64 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 9.5
	case "HIGH":
		return 8.0
	case "MEDIUM", "MODERATE":
		return 5.0
	case "LOW":
		return 2.0
	case "UNIMPORTANT", "NOT YET ASSIGNED", "END-OF-LIFE":
		return 0
	default:
		return 0
	}
}

func extractScoreFromVector(vector string) float64 {
	parts := strings.Fields(vector)
	for _, p := range parts {
		var f float64
		if _, err := fmt.Sscanf(p, "%f", &f); err == nil && f > 0 && f <= 10 {
			return f
		}
	}
	if !strings.HasPrefix(vector, "CVSS:") {
		return 0
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) == 2 {
			metrics[kv[0]] = kv[1]
		}
	}
	av  := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	ac  := map[string]float64{"L": 0.77, "H": 0.44}
	prU := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	prC := map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	ui  := map[string]float64{"N": 0.85, "R": 0.62}
	imp := map[string]float64{"N": 0.00, "L": 0.22, "H": 0.56}
	avv, ok1 := av[metrics["AV"]]
	acv, ok2 := ac[metrics["AC"]]
	uiv, ok3 := ui[metrics["UI"]]
	cv,  ok4 := imp[metrics["C"]]
	iv,  ok5 := imp[metrics["I"]]
	av2, ok6 := imp[metrics["A"]]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return 0
	}
	scope := metrics["S"]
	var prv float64
	if scope == "C" {
		prv = prC[metrics["PR"]]
	} else {
		prv = prU[metrics["PR"]]
	}
	isc := 1 - (1-cv)*(1-iv)*(1-av2)
	var iss float64
	if scope == "U" {
		iss = 6.42 * isc
	} else {
		iss = 7.52*(isc-0.029) - 3.25*math.Pow(isc-0.02, 15)
	}
	if iss <= 0 {
		return 0
	}
	exp := 8.22 * avv * acv * prv * uiv
	var base float64
	if scope == "U" {
		base = math.Min(iss+exp, 10)
	} else {
		base = math.Min(1.08*(iss+exp), 10)
	}
	return math.Round(base*10) / 10
}

func extractNestedScore(m map[string]interface{}) float64 {
	if m == nil {
		return 0
	}
	for _, key := range []string{"baseScore", "base_score", "cvss_score", "score"} {
		if v, ok := m[key]; ok {
			if f, ok2 := toFloat(v); ok2 && f > 0 {
				return f
			}
		}
	}
	for _, key := range []string{"cvss_v3", "cvss3", "cvss_v2", "cvss2", "cvss"} {
		if nested, ok := m[key]; ok {
			if nm, ok2 := nested.(map[string]interface{}); ok2 {
				if f := extractNestedScore(nm); f > 0 {
					return f
				}
			}
		}
	}
	return 0
}

func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case string:
		var f float64
		if _, err := fmt.Sscanf(n, "%f", &f); err == nil {
			return f, true
		}
	}
	return 0, false
}

func versionLessThan(a, b string) bool {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		var ai, bi int
		fmt.Sscanf(aParts[i], "%d", &ai)
		fmt.Sscanf(bParts[i], "%d", &bi)
		if ai < bi {
			return true
		}
		if ai > bi {
			return false
		}
	}
	return len(aParts) < len(bParts)
}

func severityStringToScore(s string) float64 {
	return urgencyToScore(s)
}
