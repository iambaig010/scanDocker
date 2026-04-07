package report

import (
	"sort"
	"time"

	"github.com/dockerscanner/internal/cvss"
	"github.com/dockerscanner/internal/registry"
)

// Finding represents a single security issue found during scanning
type Finding struct {
	ID          string            `json:"id"`
	Type        FindingType       `json:"type"`
	Severity    string            `json:"severity"`
	CVSSScore   float64           `json:"cvss_score,omitempty"`
	CVSSVector  string            `json:"cvss_vector,omitempty"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Remediation string            `json:"remediation"`
	Location    string            `json:"location"`
	References  []string          `json:"references,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
}

// FindingType categorizes a finding
type FindingType string

const (
	FindingTypeCVE         FindingType = "CVE"
	FindingTypeSecret      FindingType = "SECRET"
	FindingTypeSupplyChain FindingType = "SUPPLY_CHAIN"
	FindingTypeCIS         FindingType = "CIS_BENCHMARK"
	FindingTypeRuntime     FindingType = "RUNTIME_CONFIG"
	FindingTypeMalware     FindingType = "MALWARE"
)

// ScanResult holds the full results of a scan
type ScanResult struct {
	Image     string                 `json:"image"`
	Digest    string                 `json:"digest"`
	ScanTime  time.Time              `json:"scan_time"`
	Duration  time.Duration          `json:"duration_ms"`
	Manifest  *registry.ImageManifest `json:"manifest"`
	Findings  []Finding              `json:"findings"`
	Stats     ScanStats              `json:"stats"`
}

// ScanStats summarizes findings by type and severity
type ScanStats struct {
	Total     int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
	ByType    map[string]int `json:"by_type"`
	Critical  int            `json:"critical"`
	High      int            `json:"high"`
	Medium    int            `json:"medium"`
	Low       int            `json:"low"`
	Info      int            `json:"info"`
}

// ComputeStats recalculates stats from findings
func (r *ScanResult) ComputeStats() {
	r.Stats = ScanStats{
		BySeverity: make(map[string]int),
		ByType:    make(map[string]int),
	}
	for _, f := range r.Findings {
		r.Stats.Total++
		r.Stats.BySeverity[f.Severity]++
		r.Stats.ByType[string(f.Type)]++
	}
	r.Stats.Critical = r.Stats.BySeverity[cvss.SeverityCritical]
	r.Stats.High = r.Stats.BySeverity[cvss.SeverityHigh]
	r.Stats.Medium = r.Stats.BySeverity[cvss.SeverityMedium]
	r.Stats.Low = r.Stats.BySeverity[cvss.SeverityLow]
	r.Stats.Info = r.Stats.BySeverity[cvss.SeverityInfo]
}

// FilterBySeverity removes findings below the given severity threshold
func (r *ScanResult) FilterBySeverity(minSeverity string) {
	var filtered []Finding
	for _, f := range r.Findings {
		if cvss.IsAtOrAbove(f.Severity, minSeverity) {
			filtered = append(filtered, f)
		}
	}
	r.Findings = filtered
	r.ComputeStats()
}

// HasFindingsAtOrAbove returns true if any finding is at or above given severity
func (r *ScanResult) HasFindingsAtOrAbove(severity string) bool {
	for _, f := range r.Findings {
		if cvss.IsAtOrAbove(f.Severity, severity) {
			return true
		}
	}
	return false
}

// SortFindings sorts findings by severity (critical first) then by CVSS score
func (r *ScanResult) SortFindings() {
	sort.Slice(r.Findings, func(i, j int) bool {
		ri := cvss.SeverityRank[r.Findings[i].Severity]
		rj := cvss.SeverityRank[r.Findings[j].Severity]
		if ri != rj {
			return ri > rj
		}
		return r.Findings[i].CVSSScore > r.Findings[j].CVSSScore
	})
}

// FindingsByType returns findings filtered by type
func (r *ScanResult) FindingsByType(t FindingType) []Finding {
	var result []Finding
	for _, f := range r.Findings {
		if f.Type == t {
			result = append(result, f)
		}
	}
	return result
}
