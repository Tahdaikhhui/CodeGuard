# Repository security setup

The independent CodeQL workflow uses advanced setup for Python, JavaScript/TypeScript and GitHub Actions, with push, pull-request and weekly scheduled checks. The separate CodeGuard workflow scans main and publishes only its real, complete SARIF results. If a scan is incomplete the upload is skipped and the job fails, preserving prior alerts instead of reporting an incomplete clean result. Neither workflow generates mock data.

## Repository settings (owner action if not already enabled)

Open https://github.com/Tahdaikhhui/CodeGuard/settings/security_analysis .

- Enable the dependency graph if disabled.
- Enable Dependabot alerts and Dependabot security updates. The checked-in .github/dependabot.yml additionally configures weekly pip and GitHub Actions version updates; it does not by itself enable every security switch.
- Enable private vulnerability reporting and secret scanning push protection; retain existing secret scanning and security advisories.
- Retain code scanning. Use the checked-in advanced CodeQL workflow rather than enabling CodeQL default setup simultaneously. If default setup is already enabled, switch to advanced setup first.
- In the Security code scanning tool status page, delete ONLY the retired MockSecurityScanner configuration after reviewing the warning about associated alerts. Do not delete genuine CodeGuard or CodeQL configurations.
- Review results in the Security tab. A successful run or zero findings is not proof of security. Review and test dependency-update PRs; no automatic merges are configured.

The connected repository integration can write tracked configuration files, but it cannot directly modify these server-side switches or remove historical scanning configurations. Do not claim the settings are enabled without checking GitHub.

References: https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file and https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configuring-advanced-setup-for-code-scanning .
