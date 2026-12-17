# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Security Advisories:

https://github.com/wizhardhacker1/HIVE-SECURITY/security/advisories/new

Do not open a public issue for a vulnerability, and do not include key material, session tokens, or exploit payloads in the report. Describe the affected package (Windows, Linux, RHEL, or the container bundle), the version, and the impact.

## What to expect

The maintainer aims to acknowledge a report within 3 days and to share a triage decision within 7 days. A fix timeline depends on severity and on whether a release archive has to be rebuilt. You will get a chance to review the advisory before it is published.

## Supported versions

The packages in this repository are the supported line:

| Package | Version |
| --- | --- |
| Windows installer | 0.7.37 |
| Linux installer | 0.7.49 |
| RHEL installer | 0.7.50 |
| Docker and Podman bundle | 0.7.45 |

Older installers are not supported. In particular, do not trust a Windows archive that contains `data/.hms.key`. See [docs/key-management.md](docs/key-management.md).

## Operator notes

Deployment defaults, the first-run setup token, and credentialed-scan verification are described in [docs/deployment-security.md](docs/deployment-security.md).
