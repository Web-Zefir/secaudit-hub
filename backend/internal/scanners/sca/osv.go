package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const osvBaseURL = "https://api.osv.dev/v1"

type Vulnerability struct {
	PackageName    string
	PackageVersion string
	AdvisoryID     string
	CVE            string
	Severity       string
	Title          string
	Description    string
	FixedVersion   string
}

type queryBatchRequest struct {
	Queries []queryItem `json:"queries"`
}

type queryItem struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type queryBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type vulnDetails struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

func ScanDependencies(ctx context.Context, deps []Dependency) ([]Vulnerability, error) {
	if len(deps) == 0 {
		return nil, nil
	}

	client := &http.Client{Timeout: 20 * time.Second}
	var out []Vulnerability

	const batchSize = 200
	for start := 0; start < len(deps); start += batchSize {
		end := start + batchSize
		if end > len(deps) {
			end = len(deps)
		}
		chunk := deps[start:end]

		reqBody := queryBatchRequest{Queries: make([]queryItem, len(chunk))}
		for i, d := range chunk {
			reqBody.Queries[i].Package.Name = d.Name
			reqBody.Queries[i].Package.Ecosystem = "npm"
			reqBody.Queries[i].Version = d.Version
		}

		payload, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvBaseURL+"/querybatch", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("osv querybatch request: %w", err)
		}

		var batchResp queryBatchResponse
		decodeErr := json.NewDecoder(resp.Body).Decode(&batchResp)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osv querybatch status %d", resp.StatusCode)
		}
		if decodeErr != nil {
			return nil, fmt.Errorf("decode osv batch: %w", decodeErr)
		}

		for i, res := range batchResp.Results {
			if i >= len(chunk) {
				break
			}
			dep := chunk[i]
			for _, v := range res.Vulns {
				detail, err := fetchVulnDetails(ctx, client, v.ID)
				if err != nil {
					out = append(out, Vulnerability{
						PackageName:    dep.Name,
						PackageVersion: dep.Version,
						AdvisoryID:     v.ID,
						Severity:       "MEDIUM",
						Title:          fmt.Sprintf("%s in %s@%s", v.ID, dep.Name, dep.Version),
					})
					continue
				}
				out = append(out, mapDetails(dep, detail))
			}
		}
	}

	return out, nil
}

func fetchVulnDetails(ctx context.Context, client *http.Client, id string) (*vulnDetails, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, osvBaseURL+"/vulns/"+id, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv vuln %s status %d", id, resp.StatusCode)
	}
	var d vulnDetails
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

func mapDetails(dep Dependency, d *vulnDetails) Vulnerability {
	var cve string
	for _, alias := range d.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			cve = alias
			break
		}
	}

	var fixed string
	for _, aff := range d.Affected {
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed != "" {
					fixed = ev.Fixed
					break
				}
			}
			if fixed != "" {
				break
			}
		}
		if fixed != "" {
			break
		}
	}

	sev := normalizeSeverity(d.DatabaseSpecific.Severity)
	title := d.Summary
	if title == "" {
		title = fmt.Sprintf("Vulnerability %s in %s@%s", d.ID, dep.Name, dep.Version)
	}

	return Vulnerability{
		PackageName:    dep.Name,
		PackageVersion: dep.Version,
		AdvisoryID:     d.ID,
		CVE:            cve,
		Severity:       sev,
		Title:          title,
		Description:    d.Details,
		FixedVersion:   fixed,
	}
}

func normalizeSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "MEDIUM"
	}
}
