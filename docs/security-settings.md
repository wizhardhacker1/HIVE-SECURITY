# Repository settings for the owner

These are GitHub settings. They are not stored in git, and this change does not turn them on. Enable them on `wizhardhacker1/HIVE-SECURITY` after the security workflow has run once so the check names exist.

## Protect `main`

In **Settings → Rules → Rulesets** (or **Branches → Branch protection rules**), protect `main`:

- Restrict deletions.
- Block force pushes.
- Require a pull request before merging.
- Require at least 1 approval.
- Require review from Code Owners. `.github/CODEOWNERS` names `@wizhardhacker1`.
- Dismiss stale pull request approvals when new commits are pushed.
- Require status checks to pass before merging. Required checks, using the names GitHub shows after `.github/workflows/security.yml` has run:

  - `security / build-installers`
  - `security / archive-hygiene`
  - `security / gitleaks`
  - `security / semgrep`
  - `security / codeql`
  - `security / trivy`
  - `security / zap-baseline`
  - `security / tests`

- Require branches to be up to date before merging.
- Do not allow bypasses for administrators unless you have a separate break-glass account.

Issue #12 and issue #13 in the security review name the code owner as Patricia. The GitHub account that can be required as a reviewer is `@wizhardhacker1`, which is what `CODEOWNERS` and this list use.

## Pipeline scans and the deploy gate

Findings #8 and #14 use the signed-scan design in [hive-security-review#16](https://github.com/wizhardhacker1/hive-security-review/pull/16). That pull request scans the unfixed archives in `hive-security-review`. It does not scan this repository's images or locks. The jobs listed above scan this repository.

After those scans pass for a commit, the gate in that pull request signs the scanned image digests. Staging and production deploys verify the signature and then run. They are automatic.

Do not create GitHub Environments for staging or production. Do not add required reviewers on a deploy. Do not add a written approval step. This repository does not define a second deploy pipeline.
