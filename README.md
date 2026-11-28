<div align="center">

<img src="assets/codeguard-banner.svg" alt="CodeGuard — Inspect the code. Understand the risk." width="100%">

# CodeGuard

**Source security review / evidence / remediation**

A local-first static source review workspace, designed to support careful security analysis rather than promise automatic assurance.

[Quick start](#quick-start) · [Review workflow](#review-workflow) · [Coverage](#coverage) · [Reports](#reports) · [Architecture](#architecture) · [Validation](#validation)

</div>

---

## What changed

CodeGuard now uses the same bounded analysis engine for the web workspace, CLI and real CI review. The prior release's rule catalog and screenshots are retained. The former mock CI findings, unsupported accuracy claims, misleading clean-scan labels, broad test-file exclusions and separate browser-only detector have been removed from the active release.

| Workspace | Capabilities |
|---|---|
| Input | Multi-file review, drag/drop, pasted source, intentionally unsafe training example |
| Analysis | Selected Python and JavaScript AST rules, language-specific heuristic rules, universal credential indicators |
| Findings | Severity and file filters, CWE/rule IDs, local evidence context, analyst review decisions |
| Reports | Executive summary, severity chart, file coverage, remediation, print-to-PDF, JSON, CSV, SARIF |
| Privacy | Local-only Flask service, no third-party scripts, no permanent source upload folder |
| Protection | Bounded file and batch sizes, subprocess timeouts, concurrency limit, CSP, trusted hosts, same-origin requests |

## Quick start

**Windows:** from the extracted project folder, run `start-codeguard.cmd`. It creates a local virtual environment, installs the pinned dependencies and starts the loopback service. Python 3.12 is recommended. The first installation requires internet access. Open http://127.0.0.1:5000 after startup.


Python 3.10+ is recommended. CI uses Python 3.12.

```bash
git clone https://github.com/Tahdaikhhui/CodeGuard.git
cd CodeGuard
python -m venv .venv
```

Activate on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux/macOS:

```bash
source .venv/bin/activate
```

```bash
python -m pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000**. This is a local Flask application, not a static GitHub Pages service. Do not expose the development server to the public internet. A production deployment would require its own authentication, isolation, TLS, quotas, monitoring and threat model.

## Review workflow

1. Choose authorized source files or paste a snippet.
2. Run the review; inspect complete, partial, skipped, unsupported, timeout and error statuses.
3. Filter findings and reveal source context only when needed. Review the data flow and actual conditions.
4. Record analyst decisions, address issues, re-scan, and export evidence.

A complete status means the configured checks ran to completion. Zero findings does not establish security. A review label such as Resolved is analyst-entered, not an independently validated fix.

## Coverage

The live Coverage panel displays the engine's rule counts and analysis modes, with shared and inherited checks explained.

| Language | Mode |
|---|---|
| Python | Selected AST checks, bounded local source-to-sink traces, patterns |
| JavaScript / JSX | Tree-sitter syntax tree, selected structural checks and contextual patterns |
| TypeScript / TSX | Tree-sitter syntax tree, selected structural checks and JavaScript patterns |
| C / C++ | Patterns, including C rules inherited by C++ |
| Java, PHP, HTML | Patterns |
| Go, Ruby, C#, Rust, Kotlin, Swift | Limited focused patterns |

The engine also identifies possible embedded credentials and private-key markers. Findings are potential security-sensitive constructs; severity describes review priority, not confirmed exploitability. Local Python may-flow supports recognized console and Flask inputs, selected assignments, expressions and branch joins. It does not model unknown calls, loops, exceptions, full scope or cross-file flow. The engine is not interprocedural taint analysis, an SCA/CVE database, a runtime scanner, or an audit certification.

## Reports

The report studio includes an executive summary, per-file analysis status, severity-distribution graphic and remediation guidance. Use **Print / Save PDF** to create a PDF through the browser. Export the same review as JSON, spreadsheet-safe CSV or SARIF. Reports omit source excerpts; the optional source viewer is local and excluded from exports. JSON includes analyst review decisions.

Original project screenshots remain in [screenshots/](screenshots/) as historical examples; they do not depict the current interface.

## Architecture

```mermaid
flowchart LR
  A[Browser source selection] --> B[Loopback Flask API]
  C[Local CLI] --> D[Bounded analysis worker]
  B --> D
  D --> E[AST and heuristic rules]
  E --> F[Structured findings and coverage]
  F --> G[Review workspace]
  F --> H[JSON and SARIF]
  G --> I[Print report and CSV]
```

The web endpoint accepts up to 12 UTF-8 source files per request, 256 KiB per file and 4 MiB total request body. Analysis is isolated in a child process with a six-second per-file timeout and 25-second batch analysis budget. The OS/framework may use temporary storage for multipart parsing; no application upload directory is retained. Input code is not executed. Process boundaries and limits are not an OS sandbox.

### CLI

```bash
python codeguard_cli.py path/to/source --json results.json --sarif results.sarif
python codeguard_cli.py path/to/source --fail-on high
```

Exit 0 means configured checks completed and the selected gate did not fire; 1 means findings reached the selected review gate; 2 means analysis was incomplete or the invocation was invalid. Direct CLI scanning is local and intended for trusted, authorized paths.

### API

- `GET /api/health` — engine version, analysis coverage and configured limits.
- `POST /api/scan` — repeated multipart field `file`, returns structured review.

```bash
curl -F "file=@example.py" http://127.0.0.1:5000/api/scan
```

The older statistics-reset and filename-based download endpoints were removed. The old `scanner.scan_file(path)` compatibility function returns findings; prefer `scan_path(path)` for file status and warnings, or the bounded worker/API for untrusted inputs.

## Scan comparison and traces

Findings with method `data-flow` include a redacted line-level trace in the explorer, print report, JSON, CSV and SARIF. Run `python comparison.py old.json new.json --output comparison.json` for exact-location comparisons; absent findings are not verified fixes. Run `python benchmark_flow.py` for the small development fixture corpus (not an independent benchmark).

## Validation

```bash
python -m unittest discover -s tests -v
node --check static/workspace.js
```

The GitHub workflow runs regression tests and generates actual JSON/SARIF artifacts from the repository. Static findings are not automatically published as confirmed vulnerabilities. See [upgrade review](UPGRADE-REVIEW.md) for original defects, changes and remaining limitations. Test fixtures are synthetic and intentionally scoped.

## Release evidence

See [local release validation](RELEASE-VALIDATION.md) for measured scan results, benchmark limitations, launch instructions and outstanding enterprise features. GitHub Actions produces a source archive and real browser evidence when its jobs succeed.

## Repository security

See [Security policy](SECURITY.md) for responsible disclosure and [repository security setup](docs/GITHUB-SECURITY.md) for CodeQL, real CodeGuard SARIF uploads, dependency updates and the remaining owner-only security settings.

## Project boundaries

CodeGuard supports authorized defensive source review. It does not execute submitted programs. It is not a replacement for human security review or mature analyzers. Runtime dependency versions are pinned; hashes and platform-specific resolution are not yet locked; independent dependency, security, accessibility and browser testing remain necessary before production use.

---

<div align="center">

**Review carefully. Fix deliberately. Verify again.**

</div>
