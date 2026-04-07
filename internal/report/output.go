package report

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// WriteJSON writes the scan result to a JSON file or stdout
func WriteJSON(r *ScanResult, filePath string, pretty bool) error {
	r.SortFindings()

	var data []byte
	var err error
	if pretty {
		data, err = json.MarshalIndent(r, "", "  ")
	} else {
		data, err = json.Marshal(r)
	}
	if err != nil {
		return fmt.Errorf("JSON marshal error: %w", err)
	}

	if filePath == "" {
		fmt.Println(string(data))
		return nil
	}

	return os.WriteFile(filePath, data, 0644)
}

// =============================================================================
// SARIF 2.1.0 Output (GitHub Security tab compatible)
// =============================================================================

// sarifReport is the top-level SARIF document
type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool       `json:"tool"`
	Artifacts  []sarifArtifact `json:"artifacts,omitempty"`
	Results    []sarifResult   `json:"results"`
	Properties sarifProperties `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	ShortDescription sarifMessage           `json:"shortDescription"`
	FullDescription  sarifMessage           `json:"fullDescription"`
	HelpURI          string                 `json:"helpUri,omitempty"`
	Properties       map[string]interface{} `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifArtifact struct {
	Location sarifLocation `json:"location"`
	Length   int           `json:"length,omitempty"`
}

type sarifResult struct {
	RuleID    string              `json:"ruleId"`
	Level     string              `json:"level"`
	Message   sarifMessage        `json:"message"`
	Locations []sarifResultLoc    `json:"locations,omitempty"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

type sarifResultLoc struct {
	PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
}

type sarifPhysLoc struct {
	ArtifactLocation sarifLocation `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifLocation struct {
	URI       string `json:"uri,omitempty"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine,omitempty"`
}

type sarifProperties struct {
	Image     string    `json:"image,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	ScanTime  time.Time `json:"scanTime,omitempty"`
}

// WriteSARIF writes the scan result as a SARIF 2.1.0 file
func WriteSARIF(r *ScanResult, filePath string) error {
	r.SortFindings()

	// Build rule registry (deduplicated)
	rulesMap := map[string]sarifRule{}
	for _, f := range r.Findings {
		if _, exists := rulesMap[f.ID]; !exists {
			rule := sarifRule{
				ID:   f.ID,
				Name: sanitizeRuleName(f.Title),
				ShortDescription: sarifMessage{Text: f.Title},
				FullDescription:  sarifMessage{Text: f.Description},
				Properties: map[string]interface{}{
					"category": string(f.Type),
					"severity": f.Severity,
				},
			}
			if len(f.References) > 0 {
				rule.HelpURI = f.References[0]
			}
			rulesMap[f.ID] = rule
		}
	}

	// Convert map to ordered slice
	var rules []sarifRule
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !seen[f.ID] {
			rules = append(rules, rulesMap[f.ID])
			seen[f.ID] = true
		}
	}

	// Build results
	var results []sarifResult
	for _, f := range r.Findings {
		level := severityToSARIFLevel(f.Severity)

		msg := f.Description
		if f.Remediation != "" {
			msg += "\n\nRemediation: " + f.Remediation
		}
		if f.CVSSScore > 0 {
			msg += fmt.Sprintf("\n\nCVSS Score: %.1f", f.CVSSScore)
		}

		res := sarifResult{
			RuleID:  f.ID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Properties: map[string]interface{}{
				"severity":  f.Severity,
				"cvss":      f.CVSSScore,
				"type":      string(f.Type),
			},
		}

		if f.Location != "" {
			res.Locations = []sarifResultLoc{
				{
					PhysicalLocation: sarifPhysLoc{
						ArtifactLocation: sarifLocation{URI: f.Location},
					},
				},
			}
		}

		results = append(results, res)
	}

	report := sarifReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "DockerScanner",
						Version:        "1.0.0",
						InformationURI: "https://github.com/dockerscanner",
						Rules:          rules,
					},
				},
				Results: results,
				Properties: sarifProperties{
					Image:    r.Image,
					Digest:   r.Digest,
					ScanTime: r.ScanTime,
				},
			},
		},
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("SARIF marshal error: %w", err)
	}

	if filePath == "" {
		filePath = "results.sarif"
	}
	return os.WriteFile(filePath, data, 0644)
}

func severityToSARIFLevel(severity string) string {
	switch severity {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	case "LOW", "INFO":
		return "note"
	default:
		return "none"
	}
}

func sanitizeRuleName(s string) string {
	// SARIF rule names must be PascalCase or camelCase identifiers
	result := ""
	upper := true
	for _, c := range s {
		if c == ' ' || c == '-' || c == '_' {
			upper = true
			continue
		}
		if upper {
			if c >= 'a' && c <= 'z' {
				c -= 32
			}
			upper = false
		}
		result += string(c)
	}
	return result
}
