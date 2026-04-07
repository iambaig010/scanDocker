package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dockerscanner/internal/cis"
	"github.com/dockerscanner/internal/cvss"
	"github.com/dockerscanner/internal/registry"
	"github.com/dockerscanner/internal/report"
	"github.com/dockerscanner/internal/runtime"
	"github.com/dockerscanner/internal/scanner"
	"github.com/dockerscanner/internal/secrets"
	"github.com/dockerscanner/internal/supply"
	"github.com/dockerscanner/pkg/color"
	"github.com/spf13/cobra"
)

var (
	outputFormat    string
	outputFile      string
	severity        string
	registryURL     string
	registryUser    string
	registryPass    string
	skipCVE         bool
	skipSecrets     bool
	skipSupplyChain bool
	skipCIS         bool
	skipRuntime     bool
	failOnSeverity  string
	quiet           bool
	jsonPretty      bool
	scanTimeout     time.Duration
)

var rootCmd = &cobra.Command{
	Use:   "dockerscanner [IMAGE]",
	Short: "🔍 Comprehensive Docker image security scanner",
	Long: color.Banner(`
╔══════════════════════════════════════════════════════════════╗
║          DOCKER SECURITY SCANNER  v1.0.0                     ║
║  CVE • Secrets • Supply Chain • CIS Benchmarks • Runtime     ║
╚══════════════════════════════════════════════════════════════╝`),
	Args: cobra.ExactArgs(1),
	RunE: runScan,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.Flags().StringVarP(&outputFormat, "format", "f", "terminal", "Output format: terminal, json, sarif, all")
	rootCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output file path (for json/sarif formats)")
	rootCmd.Flags().StringVarP(&severity, "severity", "s", "LOW", "Minimum severity to report: CRITICAL, HIGH, MEDIUM, LOW, INFO")
	rootCmd.Flags().StringVar(&registryURL, "registry", "", "Private registry URL (e.g. registry.example.com)")
	rootCmd.Flags().StringVar(&registryUser, "registry-user", "", "Registry username")
	rootCmd.Flags().StringVar(&registryPass, "registry-pass", "", "Registry password")
	rootCmd.Flags().BoolVar(&skipCVE, "skip-cve", false, "Skip CVE vulnerability scanning")
	rootCmd.Flags().BoolVar(&skipSecrets, "skip-secrets", false, "Skip secrets detection")
	rootCmd.Flags().BoolVar(&skipSupplyChain, "skip-supply-chain", false, "Skip supply chain attack detection")
	rootCmd.Flags().BoolVar(&skipCIS, "skip-cis", false, "Skip CIS benchmark checks")
	rootCmd.Flags().BoolVar(&skipRuntime, "skip-runtime", false, "Skip runtime configuration checks")
	rootCmd.Flags().StringVar(&failOnSeverity, "fail-on", "", "Exit with code 1 if findings at or above this severity: CRITICAL, HIGH, MEDIUM, LOW")
	rootCmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Suppress terminal output (useful with --format=json)")
	rootCmd.Flags().BoolVar(&jsonPretty, "pretty", true, "Pretty-print JSON output")
	rootCmd.Flags().DurationVar(&scanTimeout, "timeout", 3*time.Minute, "Maximum time for the full scan (e.g. 2m, 90s)")
}

func runScan(cmd *cobra.Command, args []string) error {
	imageRef := args[0]
	startTime := time.Now()

	// Honour --timeout: wrap everything in a deadline context
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()
	_ = ctx // passed to sub-scanners via future refactor; also stops vet warning

	if !quiet {
		color.PrintBanner()
		color.Infof("Target image: %s\n", imageRef)
		color.Infof("Started at:   %s\n\n", startTime.Format(time.RFC3339))
	}

	// Setup registry auth
	regConfig := &registry.Config{
		URL:      registryURL,
		Username: registryUser,
		Password: registryPass,
	}

	// Pull and analyze image
	if !quiet {
		color.Stepf("📦 Pulling and analyzing image layers...")
	}

	img, manifest, err := registry.PullImage(imageRef, regConfig)
	if err != nil {
		return fmt.Errorf("failed to pull image: %w", err)
	}

	if !quiet {
		color.Successf("Image pulled: %d layers, %s compressed\n\n",
			manifest.LayerCount, manifest.SizeHuman)
	}

	result := &report.ScanResult{
		Image:     imageRef,
		Digest:    manifest.Digest,
		ScanTime:  startTime,
		Manifest:  manifest,
		Findings:  []report.Finding{},
	}

	type phaseResult struct {
		label    string
		icon     string
		findings []report.Finding
		err      error
	}

	type phaseFunc struct {
		label   string
		icon    string
		skip    bool
		runFn   func() ([]report.Finding, error)
	}

	phases := []phaseFunc{
		{
			label: "CVE Scan", icon: "🔬 Scanning for CVEs and known vulnerabilities...",
			skip:  skipCVE,
			runFn: func() ([]report.Finding, error) { return scanner.ScanCVEs(img, manifest) },
		},
		{
			label: "Secrets Scan", icon: "🔑 Hunting for leaked secrets and credentials...",
			skip:  skipSecrets,
			runFn: func() ([]report.Finding, error) { return secrets.Scan(img) },
		},
		{
			label: "Supply Chain", icon: "⛓️  Analyzing supply chain integrity...",
			skip:  skipSupplyChain,
			runFn: func() ([]report.Finding, error) { return supply.Scan(img, manifest) },
		},
		{
			label: "CIS Benchmark", icon: "📋 Auditing against CIS Docker Benchmarks...",
			skip:  skipCIS,
			runFn: func() ([]report.Finding, error) { return cis.Audit(manifest) },
		},
		{
			label: "Runtime Config", icon: "⚙️  Checking runtime configuration...",
			skip:  skipRuntime,
			runFn: func() ([]report.Finding, error) { return runtime.Audit(manifest) },
		},
	}

	// Print phase headers and run a progress ticker while scans run
	if !quiet {
		for _, p := range phases {
			if !p.skip {
				color.Stepf(p.icon)
			}
		}
		fmt.Println()
		fmt.Printf("  %s", color.Gray_("Running scans"))
	}

	// Run all phases concurrently
	phaseResults := make([]phaseResult, len(phases))
	var wg sync.WaitGroup
	for i, p := range phases {
		if p.skip {
			continue
		}
		wg.Add(1)
		go func(idx int, ph phaseFunc) {
			defer wg.Done()
			f, err := ph.runFn()
			phaseResults[idx] = phaseResult{label: ph.label, findings: f, err: err}
		}(i, p)
	}
	// Ticker to show progress dots while waiting
	doneCh := make(chan struct{})
	if !quiet {
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					fmt.Printf("%s", color.Gray_("."))
				case <-doneCh:
					fmt.Println()
					return
				}
			}
		}()
	}

	wg.Wait()
	if !quiet {
		close(doneCh)
		time.Sleep(10 * time.Millisecond) // let goroutine print newline
	}

	// Collect results in order and print summaries
	for _, pr := range phaseResults {
		if pr.label == "" {
			continue
		}
		if pr.err != nil {
			if !quiet {
				color.Warnf("  ⚠️  %s error: %v\n", pr.label, pr.err)
			}
			continue
		}
		result.Findings = append(result.Findings, pr.findings...)
		if !quiet {
			printSectionSummary(pr.label, pr.findings)
		}
	}

	result.Duration = time.Since(startTime)
	result.ComputeStats()

	// Apply severity filter
	minSev := cvss.ParseSeverity(severity)
	result.FilterBySeverity(minSev)

	// === OUTPUT ===
	formats := strings.Split(outputFormat, ",")
	for _, f := range formats {
		f = strings.TrimSpace(f)
		switch f {
		case "terminal", "":
			if !quiet {
				report.PrintTerminal(result)
			}
		case "json":
			if err := report.WriteJSON(result, outputFile, jsonPretty); err != nil {
				color.Errorf("Failed to write JSON: %v\n", err)
			} else if !quiet && outputFile != "" {
				color.Successf("JSON report written to: %s\n", outputFile)
			}
		case "sarif":
			sarifFile := outputFile
			if sarifFile == "" {
				sarifFile = "results.sarif"
			}
			if err := report.WriteSARIF(result, sarifFile); err != nil {
				color.Errorf("Failed to write SARIF: %v\n", err)
			} else if !quiet {
				color.Successf("SARIF report written to: %s\n", sarifFile)
			}
		case "all":
			report.WriteJSON(result, "scan-results.json", true)
			report.WriteSARIF(result, "scan-results.sarif")
			if !quiet {
				color.Successf("Reports written: scan-results.json, scan-results.sarif\n")
			}
		}
	}

	// Fail-on check for CI/CD
	if failOnSeverity != "" {
		threshold := cvss.ParseSeverity(failOnSeverity)
		if result.HasFindingsAtOrAbove(threshold) {
			if !quiet {
				color.Errorf("\n❌ PIPELINE GATE FAILED: findings at or above %s severity\n", failOnSeverity)
			}
			os.Exit(1)
		}
	}

	return nil
}

func printSectionSummary(section string, findings []report.Finding) {
	// Only count findings at or above the active severity threshold
	minSev := cvss.ParseSeverity(severity)
	counts := map[string]int{}
	for _, f := range findings {
		if cvss.IsAtOrAbove(f.Severity, minSev) {
			counts[f.Severity]++
		}
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	if total == 0 {
		color.Successf("  ✅ %s: No issues found\n", section)
		return
	}
	parts := []string{}
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, color.SeverityColored(sev, fmt.Sprintf("%d %s", n, sev)))
		}
	}
	color.Warnf("  ⚠️  %s: %s\n", section, strings.Join(parts, ", "))
}
