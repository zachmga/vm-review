# Security & Responsible Disclosure Policy

`vm-review` is built to help defenders and researchers turn unused GPU compute (such as expiring Colab Compute Units) into constructive **open-source software (OSS) vulnerability triage** using open-weight models.

## Defensive Scope & Coordinated Disclosure

When using `vm-review` to audit OSS dependencies, static analysis exports, or SBOMs:

1. **Verify before reporting:** Treat every `worker_note` as an unverified hypothesis. Confirm package versions, advisory applicability, and root cause against the original scanner report and upstream source before contacting maintainers.
2. **Use private disclosure channels:** Follow the target project's `SECURITY.md`, GitHub Private Vulnerability Reporting, or designated security contact. Do not open public GitHub issues for unpatched vulnerabilities.
3. **Share actionable, defensive details:** Include affected versions, root cause, verified fix/upgrade paths, and minimal reproduction steps. Do not generate or distribute weaponized exploit payloads.
4. **Respect authorization boundaries:** Only scan systems, VMs, and repositories you own or have explicit permission to assess.

## Reporting a Vulnerability in `vm-review`

If you find a security issue in `vm-review` itself (such as SSH forced-command bypass, host-key pinning bypass, symlink/FIFO handling in `vmreview-guest`, or credential leakage across subprocesses), please report it privately through this repository's GitHub Private Vulnerability Reporting tab rather than a public issue.
