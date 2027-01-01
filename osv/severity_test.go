package osv

import "testing"

func TestExtractSeverity(t *testing.T) {
	for _, tc := range []struct {
		name, label, kind, score, want string
	}{
		{name: "database label", label: " high ", want: SevHigh},
		{name: "GitHub moderate", label: "MODERATE", want: SevMedium},
		{name: "invalid score with database fallback", label: "critical", kind: "CVSS_V3", score: "malformed", want: SevCritical},
		{name: "v3 numeric", kind: "CVSS_V3", score: "7.0", want: SevHigh},
		{name: "v4 numeric", kind: "CVSS_V4", score: "9.0", want: SevCritical},
		{name: "v3.0 vector", kind: "CVSS_V3", score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", want: SevCritical},
		{name: "v3.1 changed scope", kind: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", want: SevMedium},
		{name: "v4 vector", kind: "CVSS_V4", score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N", want: SevHigh},
		{name: "unknown database label", label: "arbitrary label", want: SevUnknown},
		{name: "incomplete vector", kind: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L", want: SevUnknown},
		{name: "v4 invalid value", kind: "CVSS_V4", score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:H/SC:N/SI:N/SA:S", want: SevUnknown},
		{name: "out of range", kind: "CVSS_V3", score: "11", want: SevUnknown},
		{name: "NaN", kind: "CVSS_V4", score: "NaN", want: SevUnknown},
		{name: "partial numeric", kind: "CVSS_V3", score: "7.1not-a-score", want: SevUnknown},
		{name: "missing severity", want: SevUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := osvVuln{DbSpec: map[string]interface{}{"severity": tc.label}}
			if tc.kind != "" {
				v.Severity = []osvSev{{Type: tc.kind, Score: tc.score}}
			}
			if got := extractSeverity(v, osvPackage{}); got != tc.want {
				t.Errorf("severity = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCVSS4Scores(t *testing.T) {
	for _, tc := range []struct {
		vector string
		want   float64
	}{
		{"AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:N/SI:L/SA:L", 4.4},
		{"AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1},
		{"AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L/MSI:S/U:Red", 8.9},
		{"AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N/E:U", 5.2},
		{"AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0},
	} {
		if got := cvss4Score("CVSS:4.0/" + tc.vector); got != tc.want {
			t.Errorf("score for %s = %g, want %g", tc.vector, got, tc.want)
		}
	}
}
