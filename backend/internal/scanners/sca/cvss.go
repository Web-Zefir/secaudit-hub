package sca

import (
	"math"
	"strconv"
	"strings"
)

func parseCVSSScore(raw string) *float64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if n, err := strconv.ParseFloat(raw, 64); err == nil && n >= 0 && n <= 10 {
		v := math.Round(n*10) / 10
		return &v
	}
	if strings.HasPrefix(raw, "CVSS:3") {
		if score, ok := scoreCVSSv3(raw); ok {
			return &score
		}
	}
	return nil
}

func scoreFromQualitative(raw string) *float64 {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		v := 9.5
		return &v
	case "HIGH":
		v := 8.0
		return &v
	case "MODERATE", "MEDIUM":
		v := 5.5
		return &v
	case "LOW":
		v := 2.5
		return &v
	default:
		return nil
	}
}

func severityFromScore(score *float64) string {
	if score == nil {
		return ""
	}
	switch {
	case *score >= 9.0:
		return "CRITICAL"
	case *score >= 7.0:
		return "HIGH"
	case *score >= 4.0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func scoreCVSSv3(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	metrics := map[string]string{}
	for _, part := range parts {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			continue
		}
		metrics[kv[0]] = kv[1]
	}
	av, okAV := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
	ac, okAC := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	ui, okUI := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	scope := metrics["S"]
	prMap := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scope == "C" {
		prMap = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	pr, okPR := prMap[metrics["PR"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, okC := cia[metrics["C"]]
	i, okI := cia[metrics["I"]]
	a, okA := cia[metrics["A"]]
	if !okAV || !okAC || !okUI || !okPR || !okC || !okI || !okA || (scope != "U" && scope != "C") {
		return 0, false
	}

	iscBase := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iscBase
	} else {
		impact = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	var score float64
	if scope == "U" {
		score = math.Min(impact+exploitability, 10)
	} else {
		score = math.Min(1.08*(impact+exploitability), 10)
	}
	return math.Ceil(score*10-1e-9) / 10, true
}
