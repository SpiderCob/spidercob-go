# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks
- **Toolchain and dependencies:** Use Go 1.27.5 as declared in `go.mod`. The module is standard-library-only and does not track a `go.sum`. Review any new dependency before adding it; use `go mod tidy -diff` to check module hygiene and include `go.sum` if an approved dependency requires it.
- **Local verification:** There are no checked-in GitHub Actions workflows or Makefile; the README's CI examples are for consumers. From the repo root, run `go build ./...` and `go install ./cmd/...` to check the build and CLI installs, `go test ./...` for tests, and `go vet ./...` and `gofmt -l .` for lint and formatting (expect no paths from `gofmt`). `go run ./cmd/spidercob-osv -dir=.` smoke-tests the no-dependencies path without an API call.
- **Package and CLI contracts:** Preserve the public SDKs in `dlp/` and `osv/` and the three entry points under `cmd/`: `spidercob-dlp`, `spidercob-osv`, and `spidercob-docker`. Keep JSON results on stdout and diagnostics on stderr. Check `-fail-on` (default `HIGH`) and exit codes: `0` for complete scans below the threshold, `1` for complete scans with findings at or above it, and `2` for operational, incomplete-coverage, or usage errors (DLP and Docker exit `2` on any failed file, including mixed batches, and emit incomplete-coverage JSON records for failed files).
- **HTTP and errors:** Keep requests on clients with timeouts: DLP defaults to 60s, OSV to 15s, and Docker uses a 60s client. Close response bodies, check for HTTP 200 before decoding results, and propagate transport, status, and decoding failures rather than reporting a clean scan. Check that errors and logs don't expose credentials or sensitive payloads. Use local `httptest` servers where possible, not live credentials or scans of real files.
- **DLP:** Preserve explicit options and environment fallbacks (`SPIDERCOB_API_URL`, `SPIDERCOB_TOKEN`, `SPIDERCOB_USERNAME`, `SPIDERCOB_PASSWORD`), with a bearer token preferred over username/password login. Keep `guardian` as the default track and `sentinel` for malware; preserve query escaping when posting multipart uploads. Verify that finding values are redacted in SDK results and in both human and JSON CLI output.
- **OSV:** Check upward `go.mod` discovery and explicit `-gomod` overrides, parsing of inline and block `require` and `replace` directives, and that historical `go.sum` entries never override selected versions. Preserve dependency-to-result ordering across OSV.dev `querybatch` requests (up to 1,000 queries per batch), severity ordering, and fixed-version reporting.
- **Dockerfile scanning:** Preserve discovery of `Dockerfile`, `Dockerfile.*`, and `*.dockerfile` under `-dir`, skipping symlinks and `.git`, `node_modules`, and `vendor` directories. Keep directory uploads confined through `internal/safefile.OpenRegularInDir`; explicit Dockerfile paths, DLP inputs, and OSV manifests use `OpenRegular`. Check bearer-authenticated multipart uploads to `/api/scans/dockerfile` and redaction of secret-bearing line content in human and JSON output.
