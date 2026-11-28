# CodeGuard 3.2 — local review release

Validated analysis baseline: [run 46158290359](https://github.com/Tahdaikhhui/CodeGuard/actions/runs/46158290359) at commit `3711190cd2d2f17ec8dfbfd43b152c830a28d57d`.

| Verified evidence | Result |
| --- | --- |
| Regression tests | 49/49 passed |
| Repository source files with completed configured checks | 14/14 |
| Self-scan findings | 0 reported, not proof of security |
| Development data-flow fixtures | TP 7, TN 5, FP 0, FN 2 |
| Development fixture recall | 7/9 (77.8%) |
| Development fixture precision | 7/7 (100%), small non-independent corpus |

This release adds a Windows launcher, browser/CSV/SARIF trace parity, browser smoke-test workflow and CI-generated source ZIP. The browser smoke test uses an explicitly synthetic unsafe input and runs the real scanner; it does not execute that input. Check the exact release commit workflow before treating browser evidence as passed.

## Launch

Install Python 3.12, extract the source archive, double-click start-codeguard.cmd on Windows, or install requirements and run python app.py. Open http://127.0.0.1:5000. Do not expose this loopback development application to the internet. No billing, remote deployment or external AI services are enabled.

## Release scope

Local static review, multi-file upload, selected Python/JS/TS syntax analysis, limited Python data-flow traces, credential indicators, findings triage, real JSON/CSV/SARIF/print PDF outputs, CLI, CI and scan comparison. Review decisions are in-session unless exported. The earlier historical screenshots remain unchanged.

## Unfinished enterprise capabilities

Full interprocedural analysis, deeper language semantics, independent benchmarks, dependency advisory integration, SBOM, complete IaC scanning, persistent multi-tenant service, SSO/RBAC, resource-isolated workers, GitHub App, AI processing, independent audit, production operations and commercial traction remain outside this release. No 100% detection accuracy, certified security or valuation claim.
