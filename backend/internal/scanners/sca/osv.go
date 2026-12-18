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
	CvssScore      *float64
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
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

func ScanDependencies(ctx context.Context, deps []Dependency) ([]Vulnerability, error) {
	if len(deps) == 0 {
		return nil, nil
	}

	client := &http.Client{Timeout: 90 * time.Second}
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
		req.Header.Set("User-Agent", "secaudit-hub/sca")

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
	req.Header.Set("User-Agent", "secaudit-hub/sca")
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

	fixed := pickFixedVersion(d)

	score, qualitative := extractSeverity(d)
	sev := normalizeSeverity(qualitative)
	if sev == "MEDIUM" && score != nil {
		if fromScore := severityFromScore(score); fromScore != "" {
			sev = fromScore
		}
	}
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
		CvssScore:      score,
		Title:          title,
		Description:    d.Details,
		FixedVersion:   fixed,
	}
}

func extractSeverity(d *vulnDetails) (*float64, string) {
	var score *float64
	for _, item := range d.Severity {
		if parsed := parseCVSSScore(item.Score); parsed != nil {
			if score == nil || *parsed > *score {
				score = parsed
			}
		}
	}
	qualitative := ""
	if len(d.DatabaseSpecific) > 0 {
		var extra struct {
			Severity string `json:"severity"`
			CVSS     struct {
				Score float64 `json:"score"`
			} `json:"cvss"`
			NVD struct {
				CVSS struct {
					Score float64 `json:"score"`
				} `json:"cvss"`
			} `json:"nvd"`
		}
		if json.Unmarshal(d.DatabaseSpecific, &extra) == nil {
			qualitative = extra.Severity
			if extra.CVSS.Score > 0 {
				v := extra.CVSS.Score
				score = &v
			}
			if extra.NVD.CVSS.Score > 0 {
				v := extra.NVD.CVSS.Score
				score = &v
			}
		}
	}
	if score == nil {
		score = scoreFromQualitative(qualitative)
	}
	return score, qualitative
}

func pickFixedVersion(d *vulnDetails) string {
	var best string
	for _, aff := range d.Affected {
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed == "" {
					continue
				}
				if best == "" || versionGreater(ev.Fixed, best) {
					best = ev.Fixed
				}
			}
		}
	}
	return best
}

// versionGreater is a lightweight semver-ish compare for npm versions (digits and dots).
func versionGreater(a, b string) bool {
	as := strings.Split(strings.Split(a, "-")[0], ".")
	bs := strings.Split(strings.Split(b, "-")[0], ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var ai, bi int
		if i < len(as) {
			fmt.Sscanf(as[i], "%d", &ai)
		}
		if i < len(bs) {
			fmt.Sscanf(bs[i], "%d", &bi)
		}
		if ai != bi {
			return ai > bi
		}
	}
	return false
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
