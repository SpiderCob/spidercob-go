// Package spidercob is a Go SDK for Spidercob (https://spidercob.com).
//
// It provides two subpackages:
//
//   - [github.com/spidercob/spidercob-go/dlp] — DLP scanner: detects secrets,
//     API keys, credentials, PII (SSNs, credit cards, emails) in files and text
//     via the Spidercob API.
//
//   - [github.com/spidercob/spidercob-go/osv] — CVE scanner: scans Go module
//     dependencies declared in go.mod against OSV.dev for known vulnerabilities.
//     Free, no API key required, zero external dependencies.
//
// And two CLI binaries installable via go install:
//
//	go install github.com/spidercob/spidercob-go/cmd/spidercob-osv@latest
//	go install github.com/spidercob/spidercob-go/cmd/spidercob-dlp@latest
package spidercob
