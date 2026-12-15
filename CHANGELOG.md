# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.2] - 2026-12-15

### Changed

- Raise the Go toolchain floor to 1.27.5, which carries the fixes for
  GO-2026-6859 (`net/http`, fixed in 1.27.4), GO-2026-7037 (`net/http`,
  `net/http/httputil`, `mime/multipart`), GO-2026-7038 (`encoding/json`,
  `encoding/json/v2`), GO-2026-7039 (`mime/multipart`), GO-2026-7049 and
  GO-2026-7051 (`net/http`) and GO-2026-7052 (`net/http`,
  `net/http/httputil`). Modules that depend on go-clamav need
  `go 1.27.5` or later; older local toolchains fetch it automatically via
  `GOTOOLCHAIN=auto`.

## [0.4.1] - 2026-10-23

### Added

- A regression table for the Claude Code git-command guard
  (`scripts/testdata/guard-bash-cases.tsv`, run by
  `scripts/test-guard-bash.sh` and `make test-hooks`) runs in
  `make verify` and in the CI `lint` job. A local run without `jq`
  skips it with a warning; in CI a missing `jq` fails the job.

### Changed

- Raise the Go toolchain floor to 1.27.3, which carries the fix for
  GO-2026-6809 (`crypto/x509`). Modules that depend on go-clamav need
  `go 1.27.3` or later; older local toolchains fetch it automatically via
  `GOTOOLCHAIN=auto`.

### Fixed

- The Claude Code git-command guard (`.claude/hooks/guard-bash.sh`) now
  catches blocked commands written in other forms: git or gh behind a
  variable assignment, a path, a shell keyword or a wrapper (`env`,
  `sudo`, `sh -c`, `xargs`, ...), quoted words, short-option clusters
  (`-nm`, `-uf`), the long-option abbreviations git accepts
  (`--no-verif`, `--m` for `--mirror`), `@` for HEAD, words glued to a
  redirection (`-f>/dev/null`), redirections, comments and `-o` values
  that hid a push from main, backslash-continued lines, options written
  after a `$(...)` or backtick substitution
  (`git commit -m "$(cat <<EOF ...)" --no-verify`), a Co-Authored-By
  trailer on a later line of the command, and a push after
  `git checkout main` in the same command line.
- It also blocks `--no-verify`/`--no-gpg-sign` on every git command,
  `git push --all`/`--branches`/`--mirror`, matching and brace-expanded
  refspecs and wildcard refspecs that match main, `git send-pack`,
  signing and `core.hooksPath` overrides through `--config-env` or
  `GIT_CONFIG_*` variables, aliases, mirror remotes, push refspecs and a
  `push.default` that can push main (`matching`, `upstream`) set through
  `git -c`, `GIT_CONFIG_*` or `git config`, `git remote --mirror`,
  `git -c commit.gpgsign` values other than true, yes, on or 1,
  `git config` unsetting, emptying or removing the signing and hooks
  settings, and gh aliases carrying `--admin`.
- Each command line is read twice, as written and normalized, then twice
  more with each substitution replaced by one word if it has one, and
  twice more with the separators inside quotes turned into spaces if it
  has quotes (`git commit -m "feat(proto): x" --no-verify`). It is
  blocked if any reading blocks it, so normalization cannot hide a
  command the guard blocked before. A hook that times out lets the
  command through, so the extra readings are kept cheap: segments that
  name neither git nor gh are skipped and the whole-line trailer search
  runs once, which keeps a 1 MB heredoc command at about 4 s against the
  15 s hook timeout. Its comments no longer claim that only false blocks
  are possible: it remains an advisory layer, and rulesets and CI stay
  authoritative.

## [0.4.0] - 2026-10-14

### Changed

- Require Go 1.27: the toolchain floor moves from 1.26.6 to 1.27.2, which
  carries the fixes for GO-2026-6603, GO-2026-6611, GO-2026-6612,
  GO-2026-6613 and GO-2026-6617 (`net/http`), GO-2026-6607 (`crypto/tls`)
  and GO-2026-6608 (`net/textproto`, `mime/multipart`). Go 1.26 is no
  longer supported; modules that depend on go-clamav need `go 1.27.2` or
  later, and older local toolchains fetch it automatically via
  `GOTOOLCHAIN=auto`. No library behavior changes: the one Go 1.27 change
  near this code (`net.UnixConn` packet reads returning a bare `io.EOF`)
  does not reach the stream reads the reply readers use.
- golangci-lint is updated to v2.14.0 in CI and the Makefile. v2.12.2
  cannot load Go 1.27 export data, so `make lint` failed on any Go 1.27
  toolchain.
- CI jobs run on `ubuntu-26.04` instead of `ubuntu-latest`, so CI moves to
  a new Ubuntu release only through an edit to the CI workflow, not when
  GitHub moves the `ubuntu-latest` label. `.github/actionlint.yaml`
  registers the label, which actionlint v1.7.12 does not know yet.

## [0.3.0] - 2026-09-23

### Added

- Adversarial test hardening from the 2026-08 security audit: mid-stream
  reply scenarios (a FOUND is definitive, an OK for an unfinished stream
  fails closed, garbage falls through to the transport error), reply-size
  and client-side size-limit boundary tests (including proof that no
  connection is dialed for oversized input), an oversized-STATS rejection
  test, and a slow-drip reply test pinning the documented no-progress
  deadline semantics. `internal/clamdtest` gains `SetEarlyReply` and
  `Response.DripInterval` to script these behaviors.
- Fuzz targets for the bounded reply readers (`FuzzReadLine`,
  `FuzzReadBlock`) alongside the existing parser fuzz. `make fuzz` and
  the CI short fuzz pass now run all three via `scripts/fuzz.sh`, which
  keeps the parser's original budget, gives each reader its own, and
  fails if a target name no longer resolves (`go test -fuzz` exits 0
  when its pattern matches nothing).

### Changed

- Raise the Go toolchain floor to 1.26.6, which carries the fixes for
  GO-2026-6090 (`crypto/tls`), GO-2026-6089 (`net/http`) and GO-2026-5972
  (`encoding/asn1`). Older local toolchains fetch it automatically via
  `GOTOOLCHAIN=auto`.
- CI hardening: every GitHub Action is now pinned to a release commit SHA
  (kept current by Dependabot), checkout no longer persists credentials
  into the workspace (no job runs authenticated git commands), and
  govulncheck is pinned to a release version in CI and the Makefile
  instead of `@latest` (the vulnerability database is still fetched live
  at scan time).
- CodeRabbit is retired. Its review contract now lives in the Review
  checklist in AGENTS.md, and every PR gets an independent review against
  it before merging. The workflow checks CodeRabbit used to run now run in
  the required `lint` job: gitleaks over the whole git history,
  actionlint (both also in `make lint`) and zizmor. A separate
  `zizmor-sarif` job, the only one with `security-events: write`, also
  uploads the zizmor audit to code scanning; it does not gate, since
  zizmor exits 0 with SARIF output. YAML and Markdown style linting is
  dropped. Dependabot now waits 7 days before proposing a new version
  (security updates are not delayed).
- Reply classification is stricter: a clean verdict is now produced only
  by the exact reply lines `stream: OK` or `OK` (ADR-0005). Previously
  any `<prefix>: OK` whose prefix contained "stream"
  (case-insensitively) was accepted — including `instream (local): OK`,
  a form no released clamd has ever sent. Such replies now fail closed
  as a `ProtocolError`.
- A clean verdict now also requires a complete reply: an INSTREAM `OK`
  that ends at EOF instead of its NUL terminator fails as a
  `ProtocolError` rather than reading as clean — a cut-short detection
  reply could otherwise have looked like one (ADR-0007). clamd always
  NUL-terminates z-form replies, so conforming servers are unaffected.
- `Scan` checks its context before every `Read` on the source, so a
  cancelled scan stops reading a trickling source at once instead of
  after filling a whole chunk, and reports the cancellation. A source
  that fails on its own is still reported with its own error even when
  the context is done by then (net/http cancels the request context
  when a body read fails), so truncations and read timeouts stay
  matchable with `errors.Is`. A `Read` that blocks still cannot be
  interrupted: the `Scan` godoc, README, docs/operations.md and
  SECURITY.md now say so and show how to bound slow sources.
- The README error table lists input errors (a failing or truncated
  reader, an unusable `ScanFile` path), which are never retryable.

### Fixed

- `ScanFile` can no longer block indefinitely when the target path is
  swapped for a FIFO between the type check and the open: on unix the
  scan target is now opened non-blocking, and the existing descriptor
  re-check rejects non-regular files (ADR-0006). Hardening rather than a
  live exposure — the precondition is write access to the scanned
  directory.
- `Scan` no longer treats a source's own `io.ErrUnexpectedEOF` as end of
  input. net/http and mime/multipart report a truncated request body that
  way, so a cut-short upload was streamed to clamd as complete and could
  come back clean; it now fails with the source error and no INSTREAM
  terminator is sent. Only `io.EOF` ends a stream, and an error returned
  together with the bytes that complete a chunk is no longer dropped.
  Input past the client-side limit is still reported as
  `ErrSizeLimitExceeded` when the source fails in the same chunk (e.g.
  `http.MaxBytesReader`). A source that keeps returning `(0, nil)` now
  fails with `io.ErrNoProgress` instead of spinning forever, and one that
  reports an impossible read count fails instead of panicking.
- `examples/httpupload` now sets `http.Server.ReadTimeout`, so a client
  trickling its upload can no longer pin a goroutine and the multipart
  parser's memory indefinitely. It answers `408` when the body times out
  and `400 incomplete upload` when the client disconnects mid-body,
  instead of reporting a missing form field.

## [0.2.2] - 2026-07-30

### Added

- Integration coverage for clamd's heuristic alert behavior, verified
  against ClamAV 1.4.5 and 1.5.3: a second alert-enabled clamd service
  (`docker/clamd/clamd-strict.conf`, `AlertEncryptedArchive`,
  `AlertEncryptedDoc`, `AlertExceedsMax`, `AlertBrokenMedia`) and a
  `TestIntegrationStrict` suite asserting that a real signature outranks
  the encrypted-entry heuristic in mixed archives (with the default
  `HeuristicScanPrecedence no`), and that encrypted archives, broken
  media and exceeded limits surface as `Heuristics.*` detections rather
  than silent `OK` replies. The default-config suite now also documents
  that encrypted archives scan clean while the alerts are off.
- `internal/clamdtest`: in-memory builders for the samples behind those
  tests — a hand-rolled ZIP writer with PKWARE "ZipCrypto" encryption
  (`BuildZip`), nested archives (`NestedZip`), and broken-media samples
  (`TruncatedPNG`, `HeaderOnlyJPEG`). Standard library only; EICAR-bearing
  archives are assembled at run time and never written to disk.

## [0.2.1] - 2026-07-24

### Changed

- Raise the Go toolchain floor to 1.26.5, which carries the fix for
  GO-2026-5856 (Encrypted Client Hello privacy leak in `crypto/tls`).
  Older local toolchains fetch it automatically via `GOTOOLCHAIN=auto`.

## [0.2.0] - 2026-07-05

### Changed

- Require Go 1.26.4+ as the toolchain floor (includes current stdlib
  security fixes; older local toolchains fetch it automatically via
  GOTOOLCHAIN=auto).
- CI now tests against ClamAV 1.4 LTS (the recommended default, supported
  until 2027-08-15) and 1.5 (current regular release). ClamAV 1.0 was
  dropped from the matrix at its EOL (2025-11-28).
- `make lint` now runs golangci-lint v2 with a security-heavy
  configuration (gosec with all rules, bidichk, strict errcheck,
  exhaustive verdict switches, and more) plus govulncheck; the standalone
  staticcheck invocation was removed (bundled in golangci-lint).

### Added

- `make format`: gofumpt + gci formatting via `golangci-lint fmt`.
- Dependabot configuration (gomod, GitHub Actions, compose images).
- `examples/mockscan`: a compiled, tested example of mocking the client in
  consumer tests (consumer-defined interface idiom, fail-closed mock
  rules), plus ADR-0004 recording the decision not to export a scanner
  interface.
- Development harness for human and AI contributors: the AGENTS.md
  contract (invariants, Definition of Done, design gate), CONTRIBUTING.md,
  an ADR template plus backfilled ADRs (0002 fail-closed error model,
  0003 zero-dependency policy), a pull-request template, shared guard
  scripts (`scripts/`), repository git hooks (`githooks/`, enabled via
  `make setup`), Claude Code hooks and skills (`.claude/`), new
  `make verify` / `make setup` targets, and CI guards for the assembled
  EICAR string and the zero-dependency policy.

## [0.1.0] - 2026-07-04

### Added

- Pure-Go clamd client over `unix://` / `tcp://` sockets (stdlib only,
  `CGO_ENABLED=0`).
- `Scan`, `ScanBytes`, `ScanFile` using the INSTREAM command exclusively;
  fail-closed `ScanResult`/`Verdict` model where any error implies the zero
  result (`VerdictUnknown`).
- Error taxonomy: `ErrSizeLimitExceeded`, `ClamdError`, `ProtocolError`,
  `ConnectionError`, and `IsRetryable` for retry classification.
- Client-side stream size limit (default 25 MiB, `NoSizeLimit` to disable),
  bounded reply reads, per-operation I/O timeouts, full `context.Context`
  integration, and an optional scan concurrency cap
  (`WithMaxConcurrentScans`).
- Admin commands: `Ping`, `Version`, `Stats`, `Reload`.
- Recovery of clamd's buffered `INSTREAM size limit exceeded. ERROR` reply
  when the stream write fails mid-flight.
- Dockerized integration environment (EICAR-only hex signature database,
  unix + tcp), unit suite with a scriptable fake clamd, reply-parser fuzz
  harness, GitHub Actions CI with a clamd version matrix.
- Documentation: fail-closed contract (README.md / README.ja.md),
  SECURITY.md threat model, ADR-0001, operations guide, runnable examples
  (`basicscan`, `httpupload`).

[Unreleased]: https://github.com/PyYoshi/go-clamav/compare/v0.4.2...HEAD
[0.4.2]: https://github.com/PyYoshi/go-clamav/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/PyYoshi/go-clamav/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/PyYoshi/go-clamav/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/PyYoshi/go-clamav/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/PyYoshi/go-clamav/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/PyYoshi/go-clamav/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/PyYoshi/go-clamav/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/PyYoshi/go-clamav/releases/tag/v0.1.0
