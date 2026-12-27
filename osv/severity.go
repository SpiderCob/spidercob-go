package osv

import (
	"math"
	"strconv"
	"strings"
)

func scoreSeverity(s osvSev) string {
	if s.Type != "CVSS_V3" && s.Type != "CVSS_V4" {
		return SevUnknown
	}
	raw := strings.TrimSpace(s.Score)
	score, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		switch {
		case s.Type == "CVSS_V3" && (strings.HasPrefix(raw, "CVSS:3.0/") || strings.HasPrefix(raw, "CVSS:3.1/")):
			score = cvss3Base(raw)
		case s.Type == "CVSS_V4" && strings.HasPrefix(raw, "CVSS:4.0/"):
			score = cvss4Score(raw)
		default:
			return SevUnknown
		}
	}
	switch {
	case !(score >= 0 && score <= 10):
		return SevUnknown
	case score >= 9:
		return SevCritical
	case score >= 7:
		return SevHigh
	case score >= 4:
		return SevMedium
	default:
		return SevLow
	}
}

func vectorMetrics(vector string, required, optional map[string]string) map[string]byte {
	_, body, _ := strings.Cut(vector, "/")
	values := make(map[string]byte)
	for _, token := range strings.Split(body, "/") {
		key, value, _ := strings.Cut(token, ":")
		allowed := required[key] + optional[key]
		if len(value) != 1 || !strings.Contains(allowed, value) || values[key] != 0 {
			return nil
		}
		values[key] = value[0]
	}
	for key := range required {
		if values[key] == 0 {
			return nil
		}
	}
	return values
}

func cvss3Base(vector string) float64 {
	base := map[string]string{
		"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
		"C": "NLH", "I": "NLH", "A": "NLH",
	}
	extra := map[string]string{
		"E": "XUPFH", "RL": "XOTWU", "RC": "XURC", "CR": "XLMH", "IR": "XLMH", "AR": "XLMH",
		"MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
		"MC": "XNLH", "MI": "XNLH", "MA": "XNLH",
	}
	m := vectorMetrics(vector, base, extra)
	if m == nil {
		return -1
	}
	weight := func(key string, weights ...float64) float64 {
		return weights[strings.IndexByte(base[key], m[key])]
	}
	changed := m["S"] == 'C'
	privileges := weight("PR", .85, .62, .27)
	if changed {
		privileges = weight("PR", .85, .68, .50)
	}
	impactBase := 1 - (1-weight("C", 0, .22, .56))*(1-weight("I", 0, .22, .56))*(1-weight("A", 0, .22, .56))
	impact := 6.42 * impactBase
	if changed {
		impact = 7.52*(impactBase-.029) - 3.25*math.Pow(impactBase-.02, 15)
	}
	if impact <= 0 {
		return 0
	}
	exploitability := 8.22 * weight("AV", .85, .62, .55, .20) * weight("AC", .77, .44) * privileges * weight("UI", .85, .62)
	score := impact + exploitability
	if changed {
		score *= 1.08
	}
	return math.Ceil(math.Min(score, 10)*10-1e-10) / 10
}
