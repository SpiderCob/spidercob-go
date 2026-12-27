package main

import (
	"errors"
	"testing"

	"github.com/spidercob/spidercob-go/osv"
)

func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		name, threshold string
		severities      []string
		err             error
		want            int
	}{
		{name: "vulnerable", threshold: "HIGH", severities: []string{osv.SevMedium, osv.SevHigh}, want: 1},
		{name: "below threshold", threshold: "high", severities: []string{osv.SevMedium}},
		{name: "clean", threshold: "HIGH"},
		{name: "unknown", threshold: "HIGH", severities: []string{osv.SevUnknown}, want: 1},
		{name: "unknown at critical threshold", threshold: "CRITICAL", severities: []string{osv.SevUnknown}, want: 1},
		{name: "failed detail request", threshold: "HIGH", err: errors.New("fetch advisory TEST-1: HTTP 500"), want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result *osv.ScanResult
			if tc.err == nil {
				result = &osv.ScanResult{}
				for _, severity := range tc.severities {
					result.Vulnerabilities = append(result.Vulnerabilities, osv.Vulnerability{Severity: severity})
				}
			}
			if got := exitCode(result, tc.err, tc.threshold); got != tc.want {
				t.Errorf("exit code = %d, want %d", got, tc.want)
			}
		})
	}
}
