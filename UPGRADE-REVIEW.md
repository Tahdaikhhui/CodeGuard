# CodeGuard upgrade review

## Inspected baseline

Main commit 7257c03991c0cb357161782d7cd0b8cf05fa4e4b; repository tree, backend app, scanner rule inventory and analyzers, browser script and PDF report generator, requirements, README and workflow were inspected. Four original screenshots were identified by file metadata and retained. Their image pixels and the older non-default Codex branch were not exhaustively reviewed. The previous report used a styled PDF header, executive summary, risk matrix and severity statistics; the new report preserves the useful visual structure while removing unvalidated aggregate risk/coverage claims.

| Baseline issue | Upgrade |
|---|---|
| CI generated mock security findings and fictitious compliance scores | Real CLI scan and regression tests; artifact upload only |
| Browser and server maintained different detection logic | Browser calls the same bounded API used by CLI |
| Test paths skipped and broad keyword-based suppression | No blanket test-file skip |
| JavaScript parser returns node objects but old traversal expected dictionaries | Convert parsed AST to dictionaries, report parse failures |
| Invalid C++ backreference and broad low-specificity rules | Retain original catalog separately, exclude malformed/broad rules |
| Scan errors and unsupported paths could look like clean findings | Explicit complete/partial/skipped/unsupported/error/timeout statuses |
| Raw credentials could appear in evidence and exports | Omit source from reports; opt-in local source preview |
| Upload filename and cleanup/download workflow risks | Display-only basename; no persistent upload folder |
| Proxy headers trusted and timeout advertised without enforcement | Trusted loopback host, same-origin restriction, bounded subprocess timeout, concurrency and rate limits |
| CSP incompatible with external and inline scripts | Local external JS/CSS, strict CSP, no external assets |
| README used old owner links, unsupported Docker/coverage claims | Current links, documented local execution and scope |

## Remaining limitations

Heuristic matches may be false positives or miss vulnerabilities. AST checks are limited; aliases are resolved without full scope analysis. Modern ECMAScript syntax may be unsupported by esprima. No cross-file or interprocedural taint analysis, dependency database, complete framework audit, measured precision/recall, production authentication, resource-isolated OS sandbox, or verified PDF pagination. Source filenames can contain sensitive information; review exports before sharing. No permanent uploads are deliberately created by the application, although the multipart parser can use temporary files. Dependencies need a reproducible lock and separate audit. Browser layout and real print rendering are not independently validated. CI is the intended runtime test environment; do not claim tests passed until its result is observed.

## Original artifacts

The previous version is preserved in Git history. The historical screenshots remain in the repository. The earlier Codex branch was left untouched. The active web interface is a local Flask app; GitHub Pages cannot execute its Python analysis backend.
