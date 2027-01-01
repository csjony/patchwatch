"""Where the server's own secrets come from, and how they're kept out of logs.

Secrets are named in config by reference, never by value:

    PATCHWATCH_SESSION_KEY=env:SESSION_KEY            an environment variable
    PATCHWATCH_SESSION_KEY=file:/run/secrets/session  a mounted file (Docker or Kubernetes secrets)
    PATCHWATCH_OIDC_CLIENT_SECRET=aws:patchwatch/oidc#client_secret   AWS Secrets Manager
    PATCHWATCH_OIDC_CLIENT_SECRET=vault:secret/data/patchwatch#oidc   HashiCorp Vault KV v2

Values are cached for five minutes, so a rotated secret is picked up without a restart.
Every value read is replaced wherever it would appear in a log line of this process: its own,
the web server's or a library's, in the message or in a traceback.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import httpx

TTL_SECONDS = 300
_cache: dict[str, tuple[float, str]] = {}
_known: set[str] = set()


class SecretError(RuntimeError):
    pass


def resolve(ref: str, *, now: float | None = None) -> str:
    """Turns a reference like `file:/run/secrets/x` into the secret's value."""
    now = now if now is not None else time.monotonic()
    hit = _cache.get(ref)
    if hit and now - hit[0] < TTL_SECONDS:
        return hit[1]
    scheme, _, rest = ref.partition(":")
    if scheme == "env":
        value = os.environ.get(rest, "")
    elif scheme == "file":
        value = Path(rest).read_text().strip()
    elif scheme == "aws":
        value = _aws(rest)
    elif scheme == "vault":
        value = _vault(rest)
    else:
        raise SecretError(f"unknown secret reference {scheme!r}: use env:, file:, aws: or vault:")
    if not value:
        raise SecretError(f"secret {ref.split('#')[0]} is empty")
    _cache[ref] = (now, value)
    if len(value) >= 8:
        _known.add(value)
    return value


def _split(rest: str) -> tuple[str, str | None]:
    path, _, key = rest.partition("#")
    return path, key or None


def _aws(rest: str) -> str:
    import boto3  # optional: pip install 'patchwatch[aws]'

    name, key = _split(rest)
    raw = boto3.client("secretsmanager").get_secret_value(SecretId=name)["SecretString"]
    return str(json.loads(raw)[key]) if key else str(raw)


def _vault(rest: str, client: httpx.Client | None = None) -> str:
    path, key = _split(rest)
    addr, token = os.environ.get("VAULT_ADDR"), os.environ.get("VAULT_TOKEN")
    if not addr or not token:
        raise SecretError("vault: references need VAULT_ADDR and VAULT_TOKEN")
    c = client or httpx.Client(timeout=10)
    r = c.get(f"{addr.rstrip('/')}/v1/{path}", headers={"X-Vault-Token": token})
    r.raise_for_status()
    data = r.json()["data"]["data"]
    return str(data[key] if key else json.dumps(data))


def setting(name: str, default: str | None = None) -> str:
    """A secret setting: PATCHWATCH_<NAME> holds a reference, never the value itself."""
    ref = os.environ.get(f"PATCHWATCH_{name}")
    if ref is None:
        if default is None:
            raise SecretError(f"PATCHWATCH_{name} is not set")
        return default
    if ":" not in ref or ref.split(":", 1)[0] not in {"env", "file", "aws", "vault"}:
        raise SecretError(f"PATCHWATCH_{name} must be a reference (env:, file:, aws: or vault:), not a value")
    return resolve(ref)


def _redact(text: str) -> str:
    for value in _known:
        text = text.replace(value, "[redacted]")
    return text


def install_redaction() -> None:
    """Redacts every log record of the process, whichever logger or handler it goes through.

    A filter on one logger would miss the others: filters don't apply to child loggers, and
    uvicorn and httpx have their own. Every record is made by the record factory, so that is
    where the message and the traceback are cleaned.
    """
    make = logging.getLogRecordFactory()
    if getattr(make, "redacts", False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = make(*args, **kwargs)
        if not _known:
            return record
        # Argument by argument first, since some formatters (uvicorn's access log) read them.
        record.msg = _redact(record.msg) if isinstance(record.msg, str) else record.msg
        if isinstance(record.args, tuple):
            record.args = tuple(_redact(a) if isinstance(a, str) else a for a in record.args)
        message = record.getMessage()
        clean = _redact(message)
        if clean != message:
            record.msg, record.args = clean, None
        if record.exc_info and record.exc_info[0]:
            record.exc_text = _redact(logging.Formatter().formatException(record.exc_info))
        return record

    factory.redacts = True  # type: ignore[attr-defined]
    logging.setLogRecordFactory(factory)


def clear_cache() -> None:
    _cache.clear()
