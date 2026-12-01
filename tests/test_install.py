from __future__ import annotations

import hashlib
import io
import os
import tarfile
from pathlib import Path

import pytest

from simpli_guard.scanners import base
from simpli_guard.scanners.base import Asset, ToolSpec


def _tgz(member: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def spec(blob: bytes, digest: str | None = None) -> ToolSpec:
    asset = Asset("tool.tar.gz", digest or hashlib.sha256(blob).hexdigest(), member="tool")
    return ToolSpec("faketool", "o/r", "v1.0.0", "faketool-not-on-path", {base.platform_key(): asset})


def test_install_verifies_checksum_and_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    blob = _tgz("tool", b"#!/bin/sh\necho hi\n")
    calls: list[str] = []
    monkeypatch.setattr(base, "_download", lambda url, timeout=300: calls.append(url) or blob)
    path = base.install(spec(blob))
    assert path is not None and path.read_bytes() == b"#!/bin/sh\necho hi\n"
    assert calls == ["https://github.com/o/r/releases/download/v1.0.0/tool.tar.gz"]
    assert base.install(spec(blob)) == path and len(calls) == 1  # cached


def test_install_rejects_bad_checksum(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    blob = _tgz("tool", b"evil")
    monkeypatch.setattr(base, "_download", lambda url, timeout=300: blob)
    assert base.install(spec(blob, digest="0" * 64)) is None
    assert "checksum mismatch" in caplog.text


def test_install_skips_when_download_fails(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(url: str, timeout: float = 300) -> bytes:
        raise OSError("offline")

    monkeypatch.setattr(base, "_download", fail)
    assert base.install(spec(b"x")) is None
    assert "skipping this scanner" in caplog.text


def test_tool_cache_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIMPLI_GUARD_TOOL_CACHE", str(tmp_path))
    assert base.tool_cache_dir() == tmp_path


def _fake_path_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    bindir = tmp_path / "pathbin"
    bindir.mkdir()
    exe = bindir / name
    exe.write_text("#!/bin/sh\nexit 0\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")


def _no_subprocess(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    calls: list[object] = []
    monkeypatch.setattr(base.subprocess, "run", lambda *a, **k: calls.append(a))
    return calls


def test_checksum_mismatch_never_runs_a_path_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from simpli_guard.scanners import zizmor

    blob = _tgz("tool", b"evil")
    bad = ToolSpec(
        "zizmor",
        "o/r",
        "v1",
        "zizmor",
        {base.platform_key(): spec(blob, "0" * 64).assets[base.platform_key()]},
    )
    _fake_path_binary(tmp_path, monkeypatch, "zizmor")
    monkeypatch.setattr(base, "_download", lambda url, timeout=300: blob)
    monkeypatch.setattr(zizmor, "SPEC", bad)
    calls = _no_subprocess(monkeypatch)
    (tmp_path / "repo" / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "repo" / ".github" / "workflows" / "a.yml").write_text("on: push\n")
    res = zizmor.scan(tmp_path / "repo", tmp_path)
    assert res.status == "skipped" and "no verified binary" in res.message
    assert calls == []
    assert "skipping this scanner" in caplog.text


def test_download_failure_never_falls_back_to_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blob = _tgz("tool", b"x")
    s = ToolSpec("faketool", "o/r", "v1.0.0", "faketool-onpath", spec(blob).assets)
    _fake_path_binary(tmp_path, monkeypatch, "faketool-onpath")

    def fail(url: str, timeout: float = 300) -> bytes:
        raise OSError("offline")

    monkeypatch.setattr(base, "_download", fail)
    assert base.install(s) is None


def test_no_pinned_build_never_falls_back_to_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = ToolSpec("faketool", "o/r", "v1.0.0", "faketool-onpath", {})
    _fake_path_binary(tmp_path, monkeypatch, "faketool-onpath")
    assert base.install(s) is None


def _cached_asset(s: ToolSpec) -> Path:
    return base.tool_cache_dir() / s.name / s.tag / s.assets[base.platform_key()].name


def test_tampered_cached_download_is_never_executed(monkeypatch: pytest.MonkeyPatch) -> None:
    good = _tgz("tool", b"#!/bin/sh\necho hi\n")
    s = spec(good)
    monkeypatch.setattr(base, "_download", lambda url, timeout=300: good)
    assert base.install(s) is not None
    _cached_asset(s).write_bytes(_tgz("tool", b"#!/bin/sh\necho evil\n"))  # tampered after the install
    # re-downloaded once and verified: the clean binary comes back, never the tampered one
    path = base.install(s)
    assert path is not None and path.read_bytes() == b"#!/bin/sh\necho hi\n"
    # tampered again while the download is also bad: nothing is returned to run
    _cached_asset(s).write_bytes(_tgz("tool", b"evil"))
    monkeypatch.setattr(base, "_download", lambda url, timeout=300: b"not the pinned asset")
    assert base.install(s) is None
    assert not _cached_asset(s).exists()


def test_returned_binary_is_a_private_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    good = _tgz("tool", b"ok")
    s = spec(good)
    monkeypatch.setattr(base, "_download", lambda url, timeout=300: good)
    path = base.install(s)
    assert path is not None and path.parent == base.private_dir()
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert path != _cached_asset(s)
