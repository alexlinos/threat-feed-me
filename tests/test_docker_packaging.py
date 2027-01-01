"""Offline tests for Docker, NAS, and app-store packaging and persistence env vars."""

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


def test_dockerfile_has_oci_labels():
    df = (_ROOT / "Dockerfile").read_text(encoding="utf-8")
    for key in (
        "org.opencontainers.image.title",
        "org.opencontainers.image.description",
        "org.opencontainers.image.url",
        "org.opencontainers.image.source",
        "org.opencontainers.image.documentation",
        "org.opencontainers.image.vendor",
        "org.opencontainers.image.licenses",
    ):
        assert f"{key}=" in df, f"Missing OCI label in Dockerfile: {key}"


def test_publish_workflow_oci_labels_and_uid_smoke_test():
    wf = yaml.safe_load((_ROOT / ".github" / "workflows" / "docker-publish.yml").read_text(encoding="utf-8"))
    steps = wf["jobs"]["publish"]["steps"]

    push_step = next(s for s in steps if s.get("name") == "Build and push (amd64 + arm64)")
    labels = push_step["with"]["labels"]
    for key in (
        "org.opencontainers.image.version",
        "org.opencontainers.image.revision",
        "org.opencontainers.image.created",
    ):
        assert f"{key}=" in labels, f"Missing dynamic OCI label in publish workflow: {key}"

    smoke_step = next(s for s in steps if "arbitrary UID" in s.get("name", ""))
    run_script = smoke_step["run"]
    assert "99:100" in run_script
    assert "568:568" in run_script
    assert "/healthz" in run_script
    assert "threatfeedme.db" in run_script


def test_app_store_icon_png_valid_and_synced():
    import struct

    asset_icon = _ROOT / "assets" / "icon-512.png"
    docs_icon = _ROOT / "docs" / "assets" / "icon-512.png"
    assert asset_icon.is_file(), "assets/icon-512.png missing"
    assert docs_icon.is_file(), "docs/assets/icon-512.png missing"

    data = asset_icon.read_bytes()
    assert data == docs_icon.read_bytes(), "assets/icon-512.png and docs/assets/icon-512.png differ"
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "Not a valid PNG signature"
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (512, 512), f"Expected 512x512, got {width}x{height}"
    color_type = data[25]
    assert color_type == 6, f"Expected RGBA (color type 6), got {color_type}"


def test_unraid_template_valid_and_synced():
    import xml.etree.ElementTree as ET

    xml_path = _ROOT / "deploy" / "unraid" / "threat-feed-me.xml"
    assert xml_path.is_file(), "deploy/unraid/threat-feed-me.xml missing"
    root = ET.fromstring(xml_path.read_text(encoding="utf-8"))

    assert root.tag == "Container"
    assert root.attrib.get("version") == "2"
    assert root.findtext("Repository") == "alexlinos/threat-feed-me:latest"
    assert root.findtext("Privileged") == "false"
    assert root.findtext("WebUI") == "http://[IP]:[PORT:8080]/"
    assert (root.findtext("Icon") or "").endswith("/assets/icon-512.png")
    assert (root.findtext("TemplateURL") or "").endswith("/deploy/unraid/threat-feed-me.xml")

    extra = root.findtext("ExtraParams") or ""
    assert "--user 99:100" in extra
    assert "--stop-timeout 600" in extra

    configs = {c.attrib["Target"]: c for c in root.findall("Config")}
    assert configs["8080"].attrib["Type"] == "Port"
    assert configs["/app/data"].attrib["Type"] == "Path"
    assert configs["/app/data"].attrib["Default"].startswith("/mnt/user/appdata/threat-feed-me/")
    assert configs["/app/output"].attrib["Type"] == "Path"
    assert configs["/app/output"].attrib["Default"].startswith("/mnt/user/appdata/threat-feed-me/")
    assert configs["TZ"].attrib["Type"] == "Variable"
    assert configs["DASHBOARD_PASSWORD"].attrib["Mask"] == "true"

    for shadowed in ("OTX_API_KEY", "HONEYDB_API_ID", "HONEYDB_API_KEY", "URLHAUS_AUTH_KEY"):
        assert shadowed not in configs, f"{shadowed} must not be declared as a blank Unraid Config"
