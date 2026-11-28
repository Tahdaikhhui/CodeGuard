# Phase 0 / Phase 1 engineering record

Baseline: `82091a34aae66f325208b10915baef43860e68f5`, GitHub Actions run [46150482338](https://github.com/Tahdaikhhui/CodeGuard/actions/runs/46150482338). Artifact: 9 eligible files; 1,085 lines; 0.537 seconds; 5 high-priority heuristic matches; 8 complete, 1 partial; 20 tests passed. All five were in test fixtures, four embedded snippets and one explicitly synthetic credential. The partial file was static/workspace.js. The CI job now independently reruns the baseline at its immutable commit and verifies the counts before the new scan. Runtime results are not claimed until observed.

## Inventory and scope

Main includes 21 tracked blobs: Python API, worker, CLI, report builder, scanner, legacy rule catalog and tests; web template, script, stylesheet, SVG identity and banner; README, upgrade review, requirements and CI workflow; four historical PNGs and ignore file. Historical Codex branch remains untouched. Original reports and screenshots are preserved; screenshot pixels and all historical commits have not been exhaustively reviewed. This is a bounded Phase 1 increment, not full enterprise readiness.

## Changes

- syntax_context.py: Python tokenizer masks non-code; Tree-sitter grammars for JS, TS and TSX with syntax errors reported. Preserves template interpolation expressions. AST checks still recognize actual calls in tests.
- scanner.py: contextual regex matching, structural credential checks, exact documented fixture suppression with per-file audit reason, parser status, versioned rules. No directory-based test exemptions. Literal-dependent pattern coverage changes need continued benchmark work.
- requirements.txt: pinned direct and transitive versions observed in baseline plus selected grammar versions. No hashes or dependency security audit; Windows and macOS compatibility not yet tested.
- reporting.py: rule-pack version and recorded contextual suppression count.
- tests/test_codeguard.py: adds positive/negative syntax-context cases; synthetic redaction fixture adjusted so its host assignment does not create a false-positive.
- workflow: independent baseline reproduction; real scan exit code 2 no longer masked. Artifacts uploaded even on failure.

## Decision record

Use native Python AST + tokenize, Tree-sitter for JS/TS/TSX rather than old Esprima. This is syntax-level analysis, not TypeScript type checking or full semantic resolution. Other-language patterns remain limited. Grammar APIs: https://github.com/tree-sitter/py-tree-sitter ; https://pypi.org/project/tree-sitter-javascript/0.25.0/ ; https://pypi.org/project/tree-sitter-typescript/0.23.2/ .

## Acceptance and next steps

CI must reproduce baseline, pass tests, parse current JS, generate actual report, and accurately signal incomplete coverage. Review any remaining findings individually. Next implement bounded intraprocedural data flow, scope-aware aliases, fingerprints and benchmark corpus; test report rendering and dependency security. No customer, enterprise certification or valuation claims.
