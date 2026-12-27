"""Load deploy-gate owner and workflow identity settings."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, ".github", "pipeline-config.env")
THRESHOLDS = os.path.join(ROOT, "security", "thresholds.yml")


def load_config():
    cfg = {}
    with open(CONFIG, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            cfg[key.strip()] = val.strip().strip('"').strip("'")
    return cfg


def owner_handle():
    env = os.environ.get("OWNER_HANDLE")
    handle = env if env else load_config().get("OWNER_HANDLE", "")
    handle = handle.lstrip("@").strip()
    if not handle or not re.fullmatch(r"[A-Za-z0-9-]+", handle):
        raise SystemExit("OWNER_HANDLE missing or invalid in .github/pipeline-config.env")
    return handle.lower()


def norm(handle):
    return str(handle or "").lstrip("@").strip().lower()


def approval_workflow():
    return _workflow("APPROVAL_WORKFLOW")


def deploy_workflow():
    return _workflow("DEPLOY_WORKFLOW")


def trusted_ref():
    ref = load_config().get("TRUSTED_REF", "")
    if not re.fullmatch(r"refs/heads/[A-Za-z0-9._/-]+", ref):
        raise SystemExit("TRUSTED_REF missing or invalid in .github/pipeline-config.env")
    return ref


def deploy_event():
    event = load_config().get("DEPLOY_EVENT", "")
    if not re.fullmatch(r"[A-Za-z0-9_]+", event):
        raise SystemExit("DEPLOY_EVENT missing or invalid in .github/pipeline-config.env")
    return event


def oidc_issuer():
    issuer = load_config().get("OIDC_ISSUER", "")
    if not issuer.startswith("https://"):
        raise SystemExit("OIDC_ISSUER missing or invalid in .github/pipeline-config.env")
    return issuer


def workflow_identity(repository, workflow, ref):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository or ""):
        raise SystemExit(f"invalid repository '{repository}'")
    return f"https://github.com/{repository}/{workflow}@{ref}"


def _workflow(key):
    path = load_config().get(key, "")
    if not re.fullmatch(r"\.github/workflows/[A-Za-z0-9._-]+\.yml", path):
        raise SystemExit(f"{key} missing or invalid in .github/pipeline-config.env")
    return path


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: owner_config.py <identity|issuer|workflow|trusted-ref> ...")
    cmd = sys.argv[1]
    if cmd == "issuer":
        print(oidc_issuer())
    elif cmd == "trusted-ref":
        print(trusted_ref())
    elif cmd == "deploy-event":
        print(deploy_event())
    elif cmd == "workflow":
        kind = sys.argv[2]
        print(approval_workflow() if kind == "approval" else deploy_workflow())
    elif cmd == "identity":
        repository, kind, ref = sys.argv[2], sys.argv[3], sys.argv[4]
        workflow = approval_workflow() if kind == "approval" else deploy_workflow()
        print(workflow_identity(repository, workflow, ref))
    else:
        raise SystemExit(f"unknown command {cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
