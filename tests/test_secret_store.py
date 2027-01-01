import logging

import httpx
import pytest

from patchwatch import secret_store
from patchwatch.secret_store import SecretError, install_redaction, resolve, setting


@pytest.fixture(autouse=True)
def fresh():
    secret_store.clear_cache()


def test_env_and_file_references(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_SECRET", "from-the-environment")
    (tmp_path / "s").write_text("from-a-file\n")
    assert resolve("env:MY_SECRET") == "from-the-environment"
    assert resolve(f"file:{tmp_path / 's'}") == "from-a-file"


def test_settings_refuse_plain_values(monkeypatch):
    monkeypatch.setenv("PATCHWATCH_SESSION_KEY", "hunter2-plain-value")
    with pytest.raises(SecretError, match="must be a reference"):
        setting("SESSION_KEY")


def test_values_are_cached_then_refreshed(tmp_path):
    p = tmp_path / "s"
    p.write_text("v1-secret-value")
    assert resolve(f"file:{p}", now=0) == "v1-secret-value"
    p.write_text("v2-secret-value")
    assert resolve(f"file:{p}", now=100) == "v1-secret-value"
    assert resolve(f"file:{p}", now=400) == "v2-secret-value"


def test_vault_kv2(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example")
    monkeypatch.setenv("VAULT_TOKEN", "t")
    seen = {}

    def handler(req):
        seen["url"], seen["token"] = str(req.url), req.headers["x-vault-token"]
        return httpx.Response(200, json={"data": {"data": {"oidc": "vault-held-secret"}}})

    value = secret_store._vault("secret/data/patchwatch#oidc", httpx.Client(transport=httpx.MockTransport(handler)))
    assert value == "vault-held-secret"
    assert seen == {"url": "https://vault.example/v1/secret/data/patchwatch", "token": "t"}


@pytest.fixture
def redaction():
    make = logging.getLogRecordFactory()
    install_redaction()
    yield
    logging.setLogRecordFactory(make)


def test_secrets_are_redacted_in_every_logger(monkeypatch, caplog, redaction):
    monkeypatch.setenv("MY_SECRET", "s3cr3t-value-xyz")
    resolve("env:MY_SECRET")
    with caplog.at_level(logging.INFO):
        logging.getLogger("patchwatch.child").info("connecting with %s", "s3cr3t-value-xyz")
        logging.getLogger("httpx").info("GET https://x/?k=s3cr3t-value-xyz")
        try:
            raise ValueError("bad key s3cr3t-value-xyz")
        except ValueError:
            logging.getLogger("uvicorn.error").exception("request failed")
    assert caplog.text.count("[redacted]") >= 3 and "s3cr3t-value-xyz" not in caplog.text


def test_redaction_keeps_the_arguments_an_access_log_formats(monkeypatch, caplog, redaction):
    monkeypatch.setenv("MY_SECRET", "s3cr3t-value-xyz")
    resolve("env:MY_SECRET")
    with caplog.at_level(logging.INFO):
        logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "1.2.3.4", "GET", "/?t=s3cr3t-value-xyz", "1.1", 200)
    assert caplog.records[0].args == ("1.2.3.4", "GET", "/?t=[redacted]", "1.1", 200)


def test_empty_and_unknown(monkeypatch):
    monkeypatch.setenv("EMPTY", "")
    with pytest.raises(SecretError, match="empty"):
        resolve("env:EMPTY")
    with pytest.raises(SecretError, match="unknown"):
        resolve("gcp:projects/x")
