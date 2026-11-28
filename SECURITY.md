# Security policy

## Supported versions

Security fixes target the current maintained default branch and the latest local release. Historical branches and screenshots are retained for reference and are not actively supported. CodeGuard is a local static review application, not a certified security service.

## Reporting a vulnerability

Please use [GitHub private vulnerability reporting](https://github.com/Tahdaikhhui/CodeGuard/security/advisories/new) when available. If the private reporting form is unavailable, contact the repository maintainer privately through a published contact channel before sharing any sensitive details. Do not open a public issue containing an undisclosed vulnerability, credentials, private source code or sensitive exploitation evidence.

Include the affected version or commit, affected component, a concise explanation of the security impact, safe reproduction steps using authorized local fixtures, and suggested remediation if known. Redact secrets and unrelated personal data.

Reports will be reviewed on a best-effort basis. There is no guaranteed response time, paid bounty or commercial service-level agreement. Please coordinate disclosure with the maintainer before publishing sensitive details.

## Safe research and use

Only test systems and source code that you own or are explicitly authorized to review. Do not access third-party data, disrupt services, or publish credentials. Do not expose the local Flask development server to the public internet.

CodeGuard findings require human review. Zero findings do not demonstrate the absence of vulnerabilities. Parser failures, incomplete scans, and limitations are reported separately.

## Security maintenance

The repository uses real CodeGuard analysis, independent CodeQL workflows, dependency update configuration, and GitHub security features where enabled. Automated findings are investigated rather than treated as confirmed vulnerabilities without evidence.
