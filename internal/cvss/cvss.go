package cvss

import (
	"fmt"
	"math"
	"strings"
)

// Severity levels
const (
	SeverityInfo     = "INFO"
	SeverityLow      = "LOW"
	SeverityMedium   = "MEDIUM"
	SeverityHigh     = "HIGH"
	SeverityCritical = "CRITICAL"
)

// SeverityRank maps severity to numeric rank for comparison
var SeverityRank = map[string]int{
	SeverityInfo:     0,
	SeverityLow:      1,
	SeverityMedium:   2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

// ParseSeverity parses a severity string (case-insensitive) into canonical form
func ParseSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	case "INFO":
		return SeverityInfo
	default:
		return SeverityLow
	}
}

// ScoreToSeverity converts a CVSS score (0.0–10.0) to a severity label
func ScoreToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0.0:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// IsAtOrAbove returns true if a is at or above threshold
func IsAtOrAbove(severity, threshold string) bool {
	return SeverityRank[severity] >= SeverityRank[threshold]
}

// CVSS3Vector represents a CVSS v3 vector
type CVSS3Vector struct {
	AttackVector        string  // N=Network, A=Adjacent, L=Local, P=Physical
	AttackComplexity    string  // L=Low, H=High
	PrivilegesRequired  string  // N=None, L=Low, H=High
	UserInteraction     string  // N=None, R=Required
	Scope               string  // U=Unchanged, C=Changed
	Confidentiality     string  // N=None, L=Low, H=High
	Integrity           string  // N=None, L=Low, H=High
	Availability        string  // N=None, L=Low, H=High
	BaseScore           float64
}

// CalculateCVSS3 computes a CVSS v3.1 base score from components
func CalculateCVSS3(v CVSS3Vector) float64 {
	// Attack Vector
	avMap := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	// Attack Complexity
	acMap := map[string]float64{"L": 0.77, "H": 0.44}
	// Privileges Required (Scope Unchanged / Scope Changed)
	prMapU := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	prMapC := map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	// User Interaction
	uiMap := map[string]float64{"N": 0.85, "R": 0.62}
	// Impact
	impactMap := map[string]float64{"N": 0.00, "L": 0.22, "H": 0.56}

	av := avMap[v.AttackVector]
	ac := acMap[v.AttackComplexity]
	var pr float64
	if v.Scope == "C" {
		pr = prMapC[v.PrivilegesRequired]
	} else {
		pr = prMapU[v.PrivilegesRequired]
	}
	ui := uiMap[v.UserInteraction]

	isc := 1 - (1-impactMap[v.Confidentiality])*(1-impactMap[v.Integrity])*(1-impactMap[v.Availability])

	var iss float64
	if v.Scope == "U" {
		iss = 6.42 * isc
	} else {
		iss = 7.52*(isc-0.029) - 3.25*math.Pow(isc-0.02, 15)
	}

	exploitability := 8.22 * av * ac * pr * ui

	if iss <= 0 {
		return 0.0
	}

	var base float64
	if v.Scope == "U" {
		base = math.Min(iss+exploitability, 10)
	} else {
		base = math.Min(1.08*(iss+exploitability), 10)
	}

	// Round up to 1 decimal place
	return math.Round(base*10) / 10
}

// FormatScore formats a CVSS score for display
func FormatScore(score float64) string {
	if score == 0 {
		return "N/A"
	}
	return fmt.Sprintf("%.1f", score)
}

// VectorString returns a human-readable CVSS vector string
func VectorString(v CVSS3Vector) string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		v.AttackVector, v.AttackComplexity, v.PrivilegesRequired,
		v.UserInteraction, v.Scope, v.Confidentiality, v.Integrity, v.Availability)
}
