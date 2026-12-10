from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from dataclasses import replace
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from ca9.artifacts import fetch
from ca9.cli import main

NPM_REGISTRY = "https://registry.npmjs.org"
PACKAGE = "@example/tools"
VERSION = "1.2.3"
METADATA_URL = f"{NPM_REGISTRY}/@example%2Ftools/{VERSION}"
TARBALL_URL = f"{NPM_REGISTRY}/{PACKAGE}/-/tools-{VERSION}.tgz"
RESOLVE_ARGS = ("--pnpm-registry", NPM_REGISTRY)


def _archive(license_name="MIT", *, scripts=None) -> bytes:
    manifest = json.dumps(
        {"name": PACKAGE, "version": VERSION, "license": license_name, "scripts": scripts or {}}
    ).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, content in (
            ("package/README.md", b"Example package."),
            ("package/package.json", manifest),
        ):
            member = tarfile.TarInfo(path)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return buffer.getvalue()


def _pin(tarball: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode()


@pytest.fixture
def registry(tmp_path, monkeypatch):
    tarball = _archive()
    release = {
        "name": PACKAGE,
        "version": VERSION,
        "dist": {"tarball": TARBALL_URL, "integrity": _pin(tarball)},
    }
    archives = {TARBALL_URL: tarball}
    requests: list[str] = []

    def open_response(request, timeout):
        url = request.full_url
        requests.append(url)
        content = json.dumps(release).encode() if url == METADATA_URL else archives[url]
        response = io.BytesIO(content)
        response.headers = {"Content-Length": str(len(content))}
        return response

    opener = Mock()
    opener.open.side_effect = open_response
    monkeypatch.setattr(fetch._URLPolicy, "opener", lambda _policy: opener)

    collect = fetch.collect_artifact_snapshots

    def collect_with_cache(inventory, config):
        return collect(inventory, replace(config, cache_dir=tmp_path / "cache"))

    monkeypatch.setattr(fetch, "collect_artifact_snapshots", collect_with_cache)
    return release, archives, requests


def _write_workspace(
    repo,
    integrity,
    *,
    integrity_target="tgz",
    revision=0,
    tarball=None,
    registry_alias=None,
    declared_registry=None,
):
    (repo / "package.json").write_text('{"name":"example-root","version":"1.0.0"}')
    (repo / "policy.toml").write_text("[malware]\nenabled = false\n")
    workspace = repo / "packages/app"
    workspace.mkdir(parents=True)
    (workspace / "package.json").write_text('{"name":"example-app","version":"1.0.0"}')
    resolution = {"integrity": integrity}
    if revision:
        resolution["revision"] = revision
    if tarball is not None:
        resolution["tarball"] = tarball
    if declared_registry is not None:
        resolution["registry"] = declared_registry
    reference = f"{registry_alias}:{VERSION}" if registry_alias else VERSION
    (repo / "pnpm-lock.yaml").write_text(
        f"""\
lockfileVersion: '9.0'
settings: {{integrityTarget: {integrity_target}}}
importers:
  .:
    dependencies:
      '{PACKAGE}': {{specifier: '{reference}', version: '{reference}(react@18.3.1)'}}
  packages/app:
    dependencies:
      '{PACKAGE}': {{specifier: '{reference}', version: '{reference}(react@19.0.0)'}}
packages:
  '{PACKAGE}@{reference}':
    resolution: {json.dumps(resolution)}
snapshots:
  '{PACKAGE}@{reference}(react@18.3.1)': {{}}
  '{PACKAGE}@{reference}(react@19.0.0)': {{}}
"""
    )


def _vet(repo, *args, expected_exit_code=0):
    result = CliRunner().invoke(
        main,
        [
            "vet",
            str(repo),
            "--policy",
            str(repo / "policy.toml"),
            "--scan-artifacts",
            "-f",
            "json",
            *args,
        ],
    )
    assert result.exit_code == expected_exit_code, result.output
    return json.loads(result.output)


def _assert_archive_coverage(report, *, skip_reason=None):
    scanned = int(skip_reason is None)
    assert report["summary"]["artifact_scans"] == scanned
    assert report["summary"]["skipped_artifacts"] == 1 - scanned
    assert report["artifact_coverage"]["pnpm"] == {
        "candidates": 1,
        "scanned": scanned,
        "skipped": 1 - scanned,
        "duplicate_occurrences": 1,
        "skip_reasons": {skip_reason: 1} if skip_reason else {},
    }


def test_vet_checks_one_verified_archive_for_two_pnpm_peer_variants(tmp_path, registry):
    release, _archives, requests = registry
    _write_workspace(tmp_path, release["dist"]["integrity"])

    report = _vet(tmp_path, *RESOLVE_ARGS, "--max-pnpm-resolutions", "1")

    _assert_archive_coverage(report)
    assert requests == [METADATA_URL, TARBALL_URL]
    manifest = next((tmp_path / "cache" / "unpacked").rglob("package.json"))
    assert json.loads(manifest.read_text())["version"] == VERSION


@pytest.mark.parametrize(
    ("scripts", "expected_signals"),
    [
        ({}, []),
        ({"postinstall": "node -e \"console.log('test')\""}, ["npm-install-script-exec"]),
    ],
    ids=["benign", "install-hook"],
)
def test_vet_inspects_a_verified_archive_after_raising_the_entry_limit(
    tmp_path, registry, scripts, expected_signals
):
    release, archives, _requests = registry
    tarball = _archive(scripts=scripts)
    archives[TARBALL_URL] = tarball
    release["dist"]["integrity"] = _pin(tarball)
    _write_workspace(tmp_path, release["dist"]["integrity"])

    limited = _vet(tmp_path, *RESOLVE_ARGS, "--max-artifact-entries", "1", expected_exit_code=1)
    retried = _vet(
        tmp_path,
        *RESOLVE_ARGS,
        "--max-artifact-entries",
        "2",
        expected_exit_code=int(bool(expected_signals)),
    )

    _assert_archive_coverage(limited, skip_reason="artifact_unpack_error")
    assert (
        "artifact has too many entries: exceeds 1" in limited["findings"][0]["metadata"]["reason"]
    )
    _assert_archive_coverage(retried)
    assert [finding["signal_type"] for finding in retried["findings"]] == expected_signals
    assert [decision["action"] for decision in retried["decisions"]] == ["block"] * len(
        expected_signals
    )


@pytest.mark.parametrize("registry_digest_matches_download", [False, True])
def test_vet_refuses_to_unpack_bytes_that_do_not_match_pnpm_integrity(
    tmp_path, registry, registry_digest_matches_download
):
    release, archives, requests = registry
    _write_workspace(tmp_path, release["dist"]["integrity"])
    archives[TARBALL_URL] = _archive(license_name="ISC")
    if registry_digest_matches_download:
        release["dist"]["integrity"] = _pin(archives[TARBALL_URL])

    report = _vet(tmp_path, *RESOLVE_ARGS, "--max-artifact-entries", "20000", expected_exit_code=1)

    _assert_archive_coverage(report, skip_reason="artifact_hash_mismatch")
    assert [finding["signal_type"] for finding in report["findings"]] == ["artifact_hash_mismatch"]
    assert requests == [METADATA_URL, TARBALL_URL]
    assert not (tmp_path / "cache" / "unpacked").exists()


@pytest.mark.parametrize(
    ("args", "settings", "reason", "exit_code"),
    [
        ((), {}, "registry_not_selected", 0),
        ((*RESOLVE_ARGS, "--offline"), {}, "offline", 0),
        (("--pnpm-registry", "https://registry.unknown.test"), {}, "untrusted_registry", 0),
        ((*RESOLVE_ARGS, "--max-pnpm-resolutions", "0"), {}, "resolution_limit_reached", 0),
        ((*RESOLVE_ARGS, "--internal-package", "@example/*"), {}, "internal_package", 1),
        (RESOLVE_ARGS, {"integrity_target": "tar"}, "unsupported_integrity_target", 0),
        (RESOLVE_ARGS, {"revision": 1}, "unsupported_registry_revision", 0),
        (RESOLVE_ARGS, {"registry_alias": "team"}, "source_not_registry", 0),
        (RESOLVE_ARGS, {"declared_registry": "team"}, "explicit_archive_source_unavailable", 0),
        (
            RESOLVE_ARGS,
            {"tarball": "https://packages.example.test/tools.tgz?token=x"},
            "explicit_tarball_unavailable",
            0,
        ),
    ],
    ids=(
        "registry-unknown",
        "offline",
        "registry-untrusted",
        "resolution-limit",
        "internal",
        "uncompressed-digest",
        "registry-revision",
        "named-registry",
        "ambiguous-registry-record",
        "declared-unsupported-tarball",
    ),
)
def test_vet_skips_pnpm_resolution_when_fetch_is_unavailable(
    tmp_path, registry, args, settings, reason, exit_code
):
    release, _archives, requests = registry
    _write_workspace(tmp_path, release["dist"]["integrity"], **settings)

    report = _vet(tmp_path, *args, expected_exit_code=exit_code)

    _assert_archive_coverage(report, skip_reason=reason)
    assert any("pnpm artifact(s) skipped" in warning for warning in report["warnings"])
    assert requests == []
    assert "token=x" not in json.dumps(report)


def test_vet_does_not_follow_pnpm_metadata_to_a_different_trusted_registry(tmp_path, registry):
    release, archives, requests = registry
    _write_workspace(tmp_path, release["dist"]["integrity"])
    other_url = TARBALL_URL.replace("registry.npmjs.org", "registry.yarnpkg.com")
    release["dist"]["tarball"] = other_url
    archives[other_url] = archives[TARBALL_URL]

    report = _vet(tmp_path, *RESOLVE_ARGS)

    _assert_archive_coverage(report, skip_reason="tarball_url_blocked")
    assert requests == [METADATA_URL]


def test_vet_requires_strong_pnpm_integrity_despite_unhashed_opt_in(tmp_path, registry):
    _release, _archives, requests = registry
    _write_workspace(tmp_path, "sha512-not-a-valid-pin")

    report = _vet(tmp_path, *RESOLVE_ARGS, "--allow-unhashed-downloads")

    _assert_archive_coverage(report, skip_reason="missing_or_unsupported_integrity")
    assert requests == []


def test_vet_applies_registry_denial_to_normalized_pnpm_origin(tmp_path, registry):
    release, _archives, requests = registry
    _write_workspace(tmp_path, release["dist"]["integrity"])
    (tmp_path / "policy.toml").write_text(
        '[malware]\nenabled = false\n[registries]\ndeny = ["https://registry.npmjs.org/team/packages"]\n'
    )

    report = _vet(tmp_path, "--pnpm-registry", "https://registry.npmjs.org:443/team%2Fpackages/")

    _assert_archive_coverage(report, skip_reason="denied_registry")
    assert requests == []
