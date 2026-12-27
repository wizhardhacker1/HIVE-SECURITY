# Deploy gate

No image digest is deployed to staging or production unless the scans below
succeeded for that commit and the approval-gate job signed that digest.
The signature is the only gate. A push to main deploys that digest to staging
and then to production with no manual step.

## This repository

The workflow is `.github/workflows/security-gates.yml` in
`wizhardhacker1/HIVE-SECURITY`. It does not edit
`.github/workflows/security.yml`. That workflow, merged in pull request #1,
runs archive hygiene, gitleaks, Semgrep, CodeQL, Trivy, a ZAP baseline, and
application tests. It does not sign an image digest or deploy, so this gate
cannot take a digest from it. This workflow builds the hive and ollama images
from the Dockerfiles pull request #1 left inside
`HIVE_SECURITY_DOCKER_PODMAN_0_7_45.zip`. There is still no Dockerfile at the
repository root. The gate scans those exact digests and is the only deploy path.

`scripts/semgrep_gate.py`, `scripts/trivy_gate.py`, and `scripts/zap_gate.py`
keep the command line `security.yml` already uses. The deploy gate calls the
same files with `--exceptions-summary`. That path blocks every CRITICAL and
HIGH finding, including an unfixed HIGH.

After pull request #1 the bases are digest-pinned, the ollama image ends on
numeric uid `10002`, `/api/health` is public, and the current release archives
no longer contain `.hms.key` or a database. DAST waits for HTTP 200 from
`/api/health`. The hive image still ends with `USER hive`. A named user is not
a numeric non-root uid, so `dockerfile-policy` keeps failing until that
instruction is a numeric uid such as `10001`. The approval is not minted and
nothing is deployed while that job fails.

This workflow sets no GitHub Environment. It does not add, remove, or invoke
a required reviewer. If a production environment protection rule already
exists, it is unchanged, and Patricia decides whether it stays.

## Scans

`security-gates` runs on every push and pull request. A push to `main` continues
from the signature into staging and then production in the same workflow.

| Job | What it scans | Block |
| --- | --- | --- |
| secrets-scan | gitleaks on git history and extracted archives, plus shipped keys and databases inside `HIVE_SECURITY_*.zip` | any secret, key, or database |
| sast | Semgrep `p/default` on Python extracted from the zips | CRITICAL, HIGH |
| dependency-scan | pip resolves each requirements file, then Trivy scans those pins (Trivy ignores unpinned ranges) | CRITICAL, HIGH |
| container-scan | Trivy on the hive and ollama images built from `HIVE_SECURITY_DOCKER_PODMAN_0_7_45.zip`, one image at a time | CRITICAL, HIGH |
| dast-baseline | ZAP baseline against `http://127.0.0.1:8765/` and `/api/health` after `/data` is writable by uid 10001 | High risk |
| iac-scan | Trivy config on the bundle Dockerfiles and compose files | CRITICAL, HIGH |
| dockerfile-policy | non-root numeric user, digest-pinned bases, hadolint errors | any policy or hadolint error |
| exception-policy | `security/exceptions.yaml` | expired or invalid exception |
| policy-tests | gate unit tests | test failure |

Unfixed vulnerabilities block. There is no `continue-on-error` on these jobs.
Secrets cannot be waived.

## Exceptions

`security/exceptions.yaml` may waive a non-secret finding. Each entry needs
`id`, `severity`, `justification`, `compensating_control`, `owner`,
`approver`, `created`, and `expires`. The approver must be `wizhardhacker1`
and must not be the owner. CRITICAL entries last at most 30 days, others 90.
An exception is valid through its `expires` date (UTC) and fails the gate the
next day. The shipped file has no entries.

## Approval signal

`approval-gate` runs only when every scan job succeeded. It writes
`approval.json` for this commit, run, and the hive and ollama manifest
digests that container-scan recorded. The digest is accepted only when it
matches the image id Trivy scanned.

The job then produces three signatures, all from
`.github/workflows/security-gates.yml` via GitHub Actions OIDC:

- `cosign sign-blob` (Cosign 3.1.5, keyless) over `approval.json`
- a GitHub artifact attestation of that file
- a GitHub artifact attestation whose subject is each image digest
  (`push-to-registry: false`; nothing is pushed)

`verify_signal.sh` checks all three. Cosign must see the workflow identity,
`https://token.actions.githubusercontent.com`, this repository, the trusted
ref `refs/heads/main` (or the current ref for the in-job self-check), the
commit SHA, and the triggering event. `cosign verify-blob-attestation
--digest` checks that each image attestation's subject is the digest being
deployed. `gh attestation verify` checks the file attestation, including
`--deny-self-hosted-runners`. `verify_approval.py` then rejects a document
whose commit, run, scan list, or digests differ.

## Deploy

A push to `main` is the only deploy trigger. Pull requests are scanned and
stop after the signature. There is no `workflow_dispatch`, no deploy input,
and no GitHub Environment, so repository environment rules cannot pause the job.

After `approval-gate` signs, `deploy-staging` verifies that signature and
runs the placeholder. It then signs a staging receipt with the same workflow
identity. The certificate event is `push`. `deploy-production` runs only after
that job succeeds. It verifies the approval again and verifies the staging
receipt: same commit, same run, same digests, and a signature from
`.github/workflows/security-gates.yml` at `refs/heads/main` for a `push`.
A receipt from another run is refused.

The placeholder prints the verified digests and stops. It does not contact a
host, read a credential, or rebuild the image. Replace that step when a target
exists; keep the verification in front of it and deploy the signed digest.

Pushes to `main` are not cancelled while a deploy is in progress. Each
environment also has its own concurrency group with `cancel-in-progress: false`.
