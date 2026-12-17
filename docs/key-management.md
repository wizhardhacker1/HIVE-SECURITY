# Encryption key storage and rotation

HIVE SECURITY encrypts integration secrets, scan credentials, evidence, and reports with a Fernet key stored at `.hms.key` in the data directory. Each install creates that key the first time the application starts. Release archives do not contain `.hms.key` or `hive_mind_security.db`.

## Where the key lives

| Install | Data directory |
| --- | --- |
| Windows | `%LOCALAPPDATA%\HiveMindSecurity\data` |
| Linux and RHEL | `$XDG_DATA_HOME/HiveMindSecurity/data` or `~/.local/share/HiveMindSecurity/data` |
| Container | the `hive-data` volume, mounted at `/data` |

On Unix the application creates the file mode `0600`. On Windows it restricts the ACL to the current user with `icacls`. Keep the whole data directory limited to the service account. Back up `.hms.key` together with `hive_mind_security.db`. A backup that contains the key is itself secret.

The process does not wrap the key with DPAPI or a passphrase. Protect the data directory with the operating system permissions above, and with full-disk encryption on the host if the machine can be carried off. A future release may add OS key wrapping; this one does not.

## The installer key that must not be reused

A Windows 0.7.37 archive contained a Fernet key. Its SHA-256 fingerprint is:

```text
635282837db04e52b1dfe7dcf7f5798089899e58051ee1b40af4b515a91ab40c
```

Treat any copy of that key as public. Git history still contains that one file inside older Windows zips. Its git blob id is `f76f4cb3e4fa54a1f355fd0e2a07f1fe3a965bce`. Gitleaks flags every `data/.hms.key` file. The gate allows a finding only when the secret's SHA-256 is the fingerprint above and its git blob id is that same blob. A different key committed at `data/.hms.key` still fails. The history job also rejects an extracted member whose SHA-256 is not the fingerprint. On startup HIVE hashes the current `.hms.key`. If the fingerprint matches, it generates a new key and re-encrypts stored secrets with `cryptography.fernet.MultiFernet`, then replaces `.hms.key`. If any ciphertext cannot be decrypted, the process exits and leaves the old key file unchanged so the data can still be recovered.

A default Windows install did not use the shipped key, because the runtime data directory is not the directory the installer copied the file into. An install did use it when `HMS_DATA_DIR` pointed at that copy, or when `LOCALAPPDATA` was unset. Those installs, and any restore of a backup that still has that key, are rotated by the check above.

After a successful automatic rotation, create a new backup and keep the old backup offline. Old backup zips can still contain the previous key file. The startup log names any backup in the data directory's `backups` folder that still has one.

## Manual rotation with MultiFernet

Use this when automatic rotation refused to start, or when you are rotating a key that is not the installer key (a suspected copy, a departed administrator, a laptop that was lost). Stop HIVE first. Work on a copy of the data directory.

```python
from cryptography.fernet import Fernet, MultiFernet

old = Fernet(old_key_bytes)
new_key = Fernet.generate_key()
multi = MultiFernet([Fernet(new_key), old])
new_token = multi.rotate(old_token)
```

`old_token` is the existing Fernet token (`str` values are encoded to bytes; file tokens are the raw `*.hmsenc` bytes). `multi.rotate` decrypts with any key in the list and encrypts with the first one. Apply it to:

- string columns whose values start with `gAAAA`: `integrations.config_json` (including tokens nested in the JSON), `incident_plan_sources.text_enc`, `pentest_reports.extracted_text_enc`, `tracked_findings.description_enc`, `tracked_findings.evidence_enc`, `tracked_findings.remediation_enc`, `pentest_scans.result_enc`, `scan_credentials.secret_enc`, `scan_credentials.key_enc`, `evidence_items.notes_enc`, `pentest_report_projects.sections_enc`, `pentest_report_sources.text_enc`
- every `*.hmsenc` file under the data directory

Write `new_key` to `.hms.key` with mode `0600` (or the Windows ACL lockdown) only after every ciphertext has been rewritten. Delete the previous key from the working directory. Take a new backup. Confirm the application starts and can open an encrypted record.

Do not put key bytes into a ticket, a log, or a shell history file.
