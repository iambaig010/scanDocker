package report

import (
	"fmt"
	"strings"

	"github.com/dockerscanner/pkg/color"
)

// PrintTerminal renders the full scan result to the terminal
func PrintTerminal(r *ScanResult) {
	r.SortFindings()
	fmt.Println()
	fmt.Println(color.HorizontalRule())
	printHeader(r)
	fmt.Println(color.HorizontalRule())
	printScorecard(r)
	fmt.Println(color.HorizontalRule())

	if len(r.Findings) == 0 {
		fmt.Printf("\n  %s  No findings above threshold.\n\n", color.Green_("✅"))
		return
	}

	// Print findings by category
	categories := []struct {
		ftype FindingType
		label string
		icon  string
	}{
		{FindingTypeCVE, "CVE Vulnerabilities", "🔬"},
		{FindingTypeSecret, "Leaked Secrets", "🔑"},
		{FindingTypeSupplyChain, "Supply Chain Issues", "⛓️ "},
		{FindingTypeMalware, "Malware / Cryptominers", "☠️ "},
		{FindingTypeCIS, "CIS Benchmark Failures", "📋"},
		{FindingTypeRuntime, "Runtime Misconfigurations", "⚙️ "},
	}

	for _, cat := range categories {
		findings := r.FindingsByType(cat.ftype)
		if len(findings) == 0 {
			continue
		}
		printCategory(cat.icon, cat.label, findings)
	}

	printFooter(r)
}

func printHeader(r *ScanResult) {
	fmt.Printf("\n  %s %s\n", color.Bold_("Image:"), color.Cyan_(r.Image))
	if r.Digest != "" {
		fmt.Printf("  %s %s\n", color.Bold_("Digest:"), color.Gray_(r.Digest))
	}
	if r.Manifest != nil {
		fmt.Printf("  %s %s/%s  %s\n",
			color.Bold_("Platform:"),
			r.Manifest.OS, r.Manifest.Arch,
			color.Gray_(r.Manifest.SizeHuman))
		if r.Manifest.Created.Year() > 2000 {
			fmt.Printf("  %s %s\n", color.Bold_("Created:"), r.Manifest.Created.Format("2006-01-02 15:04:05 UTC"))
		}
	}
	fmt.Printf("  %s %s\n\n", color.Bold_("Scan took:"), r.Duration.Round(1e6).String())
}

func printScorecard(r *ScanResult) {
	fmt.Printf("\n  %s\n\n", color.Bold_("FINDINGS SUMMARY"))

	// Big severity counts
	fmt.Printf("  ")
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		count := r.Stats.BySeverity[sev]
		badge := color.SeverityBadge(sev)
		fmt.Printf("%s %s  ", badge, color.Bold_(fmt.Sprintf("%3d", count)))
	}
	fmt.Println()
	fmt.Println()

	// By type breakdown
	typeLabels := map[string]string{
		"CVE":            "CVE Vulnerabilities",
		"SECRET":         "Leaked Secrets",
		"SUPPLY_CHAIN":   "Supply Chain",
		"CIS_BENCHMARK":  "CIS Benchmark",
		"RUNTIME_CONFIG": "Runtime Config",
		"MALWARE":        "Malware/Miners",
	}
	for k, v := range typeLabels {
		if n := r.Stats.ByType[k]; n > 0 {
			fmt.Printf("  %-26s %s\n", color.Gray_(v+":")  , color.Bold_(fmt.Sprintf("%d", n)))
		}
	}
	fmt.Println()
}

func printCategory(icon, label string, findings []Finding) {
	// Count by severity
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}

	sevParts := []string{}
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		if n := counts[sev]; n > 0 {
			sevParts = append(sevParts, color.SeverityColored(sev, fmt.Sprintf("%d %s", n, sev)))
		}
	}

	fmt.Printf("\n  %s %s  %s\n", icon, color.Bold_(label), strings.Join(sevParts, "  "))
	fmt.Printf("  %s\n", color.HorizontalRule())

	for _, f := range findings {
		printFinding(f)
	}
}

func printFinding(f Finding) {
	emoji := color.SeverityEmoji(f.Severity)
	badge := color.SeverityBadge(f.Severity)

	// Score display
	scoreStr := ""
	if f.CVSSScore > 0 {
		scoreStr = color.Gray_(fmt.Sprintf(" [CVSS %.1f]", f.CVSSScore))
	}

	fmt.Printf("\n  %s %s %s %s%s\n",
		emoji, badge, color.Bold_(f.ID), color.Cyan_(f.Title), scoreStr)

	if f.Description != "" {
		wrapped := wordWrap(f.Description, 64)
		for _, line := range wrapped {
			fmt.Printf("     %s\n", color.Gray_(line))
		}
	}
	if f.Location != "" {
		fmt.Printf("     %s %s\n", color.Bold_("Location:"), color.Yellow_(f.Location))
	}
	if f.Remediation != "" {
		fmt.Printf("     %s %s\n", color.Bold_("Fix:"), color.Green_(f.Remediation))
	}
	if len(f.References) > 0 {
		fmt.Printf("     %s %s\n", color.Bold_("Ref:"), color.Cyan_(f.References[0]))
	}
}

func printFooter(r *ScanResult) {
	fmt.Println()
	fmt.Println(color.HorizontalRule())

	// Risk rating
	riskScore, riskLabel := computeRiskScore(r)
	riskColor := color.SeverityColor(riskLabel)
	fmt.Printf("\n  %s %s%s (score: %.0f/100)%s\n\n",
		color.Bold_("Overall Risk:"),
		riskColor, riskLabel, riskScore, color.Reset)

	if r.Stats.Critical > 0 {
		fmt.Printf("  %s %d critical findings require immediate attention.\n",
			color.Red_("⚠ "), r.Stats.Critical)
	}
	if r.Stats.High > 0 {
		fmt.Printf("  %s %d high severity findings should be addressed before deployment.\n",
			color.Yellow_("⚠ "), r.Stats.High)
	}

	fmt.Println()
	fmt.Printf("  %s: Use --format=sarif --output=results.sarif to integrate with GitHub Security tab\n",
		color.Cyan_("CI/CD Tip"))
	fmt.Printf("  %s: Add --fail-on=HIGH to block deployments with critical/high findings\n\n",
		color.Cyan_("Pipeline Tip"))
}

func computeRiskScore(r *ScanResult) (float64, string) {
	score := float64(r.Stats.Critical)*25 +
		float64(r.Stats.High)*10 +
		float64(r.Stats.Medium)*3 +
		float64(r.Stats.Low)*0.5

	score = min(score, 100)

	switch {
	case score >= 75:
		return score, "CRITICAL"
	case score >= 40:
		return score, "HIGH"
	case score >= 15:
		return score, "MEDIUM"
	case score > 0:
		return score, "LOW"
	default:
		return score, "INFO"
	}
}

func min(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func wordWrap(text string, width int) []string {
	if len(text) <= width {
		return []string{text}
	}
	var lines []string
	words := strings.Fields(text)
	current := ""
	for _, word := range words {
		if len(current)+len(word)+1 > width {
			if current != "" {
				lines = append(lines, current)
			}
			current = word
		} else {
			if current == "" {
				current = word
			} else {
				current += " " + word
			}
		}
	}
	if current != "" {
		lines = append(lines, current)
	}
	return lines
}
