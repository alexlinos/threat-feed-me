"""Offline tests for Synology / NAS Docker packaging and persistence env vars."""

from __future__ import annotations

import os
from pathlib import Path
import yaml

from threatfeedme import core

_ROOT = Path(__file__).resolve().parent.parent


def testresolve_db_path_precedence(monkeypatch, tmp_path):
    monkeypatch.delenv("TFM_DB_PATH", raising=False)
    monkeypatch.delenv("TFM_DATA_DIR", raising=False)

    cfg = {"database": {"path": "/from/config.db"}}
    assert core.resolve_db_path(cfg) == "/from/config.db"
    assert core.resolve_db_path({}) == "./data/threatfeedme.db"

    monkeypatch.setenv("TFM_DATA_DIR", str(tmp_path / "nas-data"))
    # moves the default, never a path the operator configured: the image bakes
    # TFM_DATA_DIR, so outranking config.yaml meant a new, empty database
    assert core.resolve_db_path({}) == os.path.join(str(tmp_path / "nas-data"), "threatfeedme.db")
    assert core.resolve_db_path(cfg) == "/from/config.db"

    explicit = str(tmp_path / "custom" / "my.db")
    monkeypatch.setenv("TFM_DB_PATH", explicit)
    assert core.resolve_db_path(cfg) == explicit


def test_env_file_follows_data_dir_and_tfm_env_file(monkeypatch, tmp_path):
    monkeypatch.setenv("TFM_DATA_DIR", str(tmp_path / "nas-data"))
    monkeypatch.delenv("TFM_DB_PATH", raising=False)
    monkeypatch.delenv("TFM_ENV_FILE", raising=False)
    monkeypatch.setattr(core, "_initialized", True)
    monkeypatch.setattr(core, "_db_path", core.resolve_db_path({}))

    assert core.env_file() == os.path.join(str(tmp_path / "nas-data"), ".env")

    custom_env = str(tmp_path / "secrets" / "tfm.env")
    monkeypatch.setenv("TFM_ENV_FILE", custom_env)
    assert core.env_file() == custom_env
    assert (tmp_path / "secrets").is_dir()


def test_dockerfile_exposes_synology_volumes_and_env():
    df = (_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'VOLUME ["/app/data", "/app/output"]' in df
    assert "USER appuser" in df
    assert "TFM_DATA_DIR=/app/data" in df
    assert "DASHBOARD_PORT=8080" in df
    assert "TZ=UTC" in df
    assert "HOME=/tmp" in df


def test_synology_compose_valid_and_synced():
    compose = yaml.safe_load((_ROOT / "docker-compose.synology.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["threat-feed-me"]
    assert "build" not in svc
    assert svc["image"] == "alexlinos/threat-feed-me:latest"
    vols = svc["volumes"]
    assert any(v.endswith(":/app/data") for v in vols)
    assert any(v.endswith(":/app/output") for v in vols)
    env_str = "\n".join(str(x) for x in svc["environment"])
    assert "TFM_DATA_DIR=/app/data" in env_str
    assert "TZ=UTC" in env_str
    assert "/healthz" in " ".join(svc["healthcheck"]["test"])
