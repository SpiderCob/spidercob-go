package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spidercob/spidercob-go/dlp"
)

func TestDLPOutputRedactsRawSecrets(t *testing.T) {
	const rawSecret = "ghp_1234567890abcdefghijklmnopQRSTUV"
	res := &dlp.ScanResult{
		ID:          1,
		File:        "/tmp/secrets.env",
		Verdict:     "BLOCK",
		RiskLevel:   "CRITICAL",
		ThreatScore: 98,
		HasFindings: true,
		Findings: []dlp.Finding{
			{
				Type:        "GITHUB_TOKEN",
				Severity:    "CRITICAL",
				Description: "GitHub Personal Access Token",
				Value:       rawSecret,
			},
		},
	}

	var humanBuf bytes.Buffer
	printHuman(&humanBuf, res)
	humanOut := humanBuf.String()
	if strings.Contains(humanOut, rawSecret) {
		t.Fatalf("human stdout leaked raw secret:\n%s", humanOut)
	}
	if !strings.Contains(humanOut, dlp.RedactedValue) {
		t.Fatalf("expected human stdout to contain %q:\n%s", dlp.RedactedValue, humanOut)
	}

	var jsonBuf bytes.Buffer
	if err := writeJSON(&jsonBuf, res); err != nil {
		t.Fatalf("writeJSON failed: %v", err)
	}
	jsonOut := jsonBuf.String()
	if strings.Contains(jsonOut, rawSecret) {
		t.Fatalf("JSON output leaked raw secret:\n%s", jsonOut)
	}

	var decoded dlp.ScanResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON output: %v", err)
	}
	if len(decoded.Findings) != 1 || decoded.Findings[0].Value != dlp.RedactedValue {
		t.Fatalf("expected redacted finding value in JSON, got %+v", decoded.Findings)
	}
}
