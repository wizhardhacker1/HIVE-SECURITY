"""One log format for every HIVE package, with redaction before a line is written."""
from __future__ import annotations

import logging
import os
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

_SECRETS: set[str] = set()
_PATTERNS = (
    re.compile(r"gAAAA[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)\b(password|secret|token|authorization|api[_-]?key)\b\s*[=:]\s*\S+"),
    re.compile(r"(?i)\bbearer\s+\S+"),
)
_LOGGER: logging.Logger | None = None


def remember(value: str) -> None:
    text = (value or "").strip()
    if len(text) >= 6:
        _SECRETS.add(text)


def forget() -> None:
    _SECRETS.clear()


def encode_log_value(value: object) -> str:
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def scrub(value: object) -> str:
    text = "" if value is None else str(value)
    for secret in list(_SECRETS):
        if secret:
            text = text.replace(secret, "[redacted]")
    for pattern in _PATTERNS:
        text = pattern.sub("[redacted]", text)
    return text


def redact(value: object) -> str:
    return encode_log_value(scrub(value))


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


def logger() -> logging.Logger:
    if _LOGGER is None:
        raise RuntimeError("logging is not configured")
    return _LOGGER


def configure(data_dir: Path) -> logging.Logger:
    global _LOGGER
    if _LOGGER is not None:
        return _LOGGER
    log = logging.getLogger("hive")
    log.setLevel(logging.INFO)
    log.propagate = False
    redactor = RedactFilter()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    stream = logging.StreamHandler()
    stream.addFilter(redactor)
    stream.setFormatter(formatter)
    log.addHandler(stream)
    log_dir = Path(os.getenv("HMS_LOG_DIR", data_dir / "logs"))
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "hive.log"
    try:
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)
        if os.name != "nt":
            os.chmod(path, 0o600)
    except OSError:
        pass
    max_bytes = int(os.getenv("HMS_LOG_MAX_BYTES", "1000000"))
    handler = RotatingFileHandler(path, maxBytes=max(256, max_bytes), backupCount=3)
    handler.addFilter(redactor)
    handler.setFormatter(formatter)
    log.addHandler(handler)
    _LOGGER = log
    return log


def log_failure(code: str, exc: BaseException | None = None, **fields: object) -> None:
    parts = [f"code={encode_log_value(code)}"]
    if exc is not None:
        parts.append(f"exc={encode_log_value(type(exc).__name__)}")
    for key, value in fields.items():
        parts.append(f"{encode_log_value(key)}={redact(value)}")
    logger().warning(" ".join(parts))
