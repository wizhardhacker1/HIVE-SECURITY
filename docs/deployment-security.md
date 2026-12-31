# Deployment security

## First-run administrator

`POST /api/auth/setup` creates the first administrator. It stays closed after that account exists: later calls return 404, including if every user is later deleted. Creation runs inside a SQLite `BEGIN IMMEDIATE` transaction so two racing requests cannot create two administrators.

The request must include the one-time setup token. On first start the application writes it to `.hms_setup_token` in the data directory, mode `0600`, and prints it once in the process log. A later start prints only the file path. The token is deleted after a successful setup.

The login page asks for the token on first run. Send it as `setup_token` in the JSON body. It is not returned by `/api/auth/status`.

Container quick start:

```text
docker compose logs hive
```

or read `.hms_setup_token` from the `hive-data` volume.

The published port defaults to `127.0.0.1`. A check that allowed setup only from a loopback peer inside the container would reject the host browser, because Docker presents that connection from the bridge gateway. The token is the control that still works for that path. Set `HIVE_BIND_IP` only when you intend the port to be reachable beyond the host.

## Network bind, Host header, and cookies

`compose.yaml` publishes HIVE on `127.0.0.1` unless `HIVE_BIND_IP` is set. `HMS_ALLOWED_HOSTS` defaults to `localhost,127.0.0.1`. Do not set it to `*`; that value disables the Host check, and the process logs a warning if it is set.

Inside the container the process still listens on `0.0.0.0` so the published host port can connect. The host publish address is what keeps the service off the LAN.

For a LAN or macvlan deployment, set `HMS_ALLOWED_HOSTS` to the exact names and IPs the browser will send, terminate TLS at a reverse proxy, and set `HMS_HTTPS=1`. That marks the session cookie `Secure` and sends `Strict-Transport-Security`. Leave `HMS_HTTPS` unset for plain HTTP on loopback, or the browser will not store the cookie.

## Ollama installers

`SETUP_LOCAL_AI.sh` and `ENSURE_LOCAL_AI.ps1` download the official Ollama install script only when Ollama is not already installed. They execute it only after the file matches a SHA-256 pinned in the script (recorded 2026-12-17). A mismatch stops the install.

To install without the remote script, install Ollama from a package you have verified yourself, then re-run the HIVE local-AI script. It reuses an Ollama that is already on `127.0.0.1:11434`.

The container starts from `ollama/ollama:0.40.23` pinned by digest. The image build replaces `/usr/bin/ollama` with a binary compiled from that tag using Go 1.26.12 and `golang.org/x/net` v0.64.0, because the upstream binary is still linked against the vulnerable standard library and `x/net`. It runs as uid 10002 and stores models in `/var/lib/ollama`, not `/root/.ollama`. Capability drops in `compose.yaml` do not grant GPUs. Add a device only if you have decided to use one.

### Upgrading an ollama-data volume created by the root image

The previous image ran as root and stored models under `/root/.ollama`. A named volume from that image is still owned by root. The new process cannot read it until the files are given to uid 10002. Stop the containers, then:

```text
docker run --rm -v ollama-data:/data alpine chown -R 10002:10002 /data
```

Podman uses the same volume mount and the same numeric owner. If the models are still in a directory named `.ollama` inside that volume, move them to the volume root (the mount is `/var/lib/ollama`) before starting the new container. Do not keep the volume mounted at `/root/.ollama`.

## Credentialed scans

SSH host-key verification is on. The client loads `ssh_known_hosts` from the data directory and rejects unknown keys. The error includes the SHA-256 fingerprint. Either add that key to `ssh_known_hosts`, save the fingerprint in the credential profile field `ssh_host_key_sha256`, or opt out.

WinRM uses HTTPS on port 5986 and validates the certificate. The previous default was plaintext HTTP on port 5985 with certificate checks disabled. That path is now an explicit opt-out.

Opt out for one profile in User Administration by clearing "Verify SSH host keys" or "Verify WinRM TLS", or by the API fields `verify_host_key` and `verify_winrm_tls` (`false`). A host-wide opt-out is `HMS_SSH_INSECURE_HOST_KEY=1` or `HMS_WINRM_INSECURE_TLS=1`. Either opt-out is recorded as a medium finding on the scan. Leave them unset for normal use.

## Container hardening

Both compose files set `cap_drop: [ALL]`, `no-new-privileges`, a read-only root filesystem, a tmpfs on `/tmp`, and a process limit. The HIVE image is a multi-stage build from a digest-pinned `python:3.13-alpine`, runs as uid `10001`, and upgrades Alpine packages during the build. It does not install `openssh-client` or `iputils-ping`; SSH scans use Paramiko. `ca-certificates` stays, because the application fetches threat feeds over HTTPS.

No memory limit is set. Llama 3.2 3B needs several gigabytes, and a low limit would stop the documented local model from loading.
