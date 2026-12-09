from __future__ import annotations

import json
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from ca9.cli import main
from ca9.inventory import build_inventory
from ca9.readers.pnpm_lock import read_pnpm_lock

WORKSPACE_LOCK = """\
---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm: {specifier: '12.26.0', version: '12.26.0'}
packages:
  pnpm@12.26.0:
    resolution: {integrity: sha512-pnpm}
  '@pnpm/exe.darwin-arm64@12.26.0':
    resolution: {integrity: sha512-darwin}
snapshots:
  pnpm@12.26.0:
    optionalDependencies:
      '@pnpm/exe.darwin-arm64': '12.26.0'
  '@pnpm/exe.darwin-arm64@12.26.0':
    optional: true
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      example-app: {specifier: 'workspace:*', version: 'link:packages/app'}
    devDependencies:
      '@example/ui': {specifier: '^2.0.0', version: '2.0.0(react@18.3.1)'}
    optionalDependencies:
      file-watcher: {specifier: '1.2.0', version: '1.2.0'}
  packages/app:
    dependencies:
      '@example/ui': {specifier: '^2.0.0', version: '2.0.0(react@19.0.0)'}
      example-fixture: {specifier: 'file:./fixture', version: 'file:packages/app/fixture'}
      react: {specifier: '19.0.0', version: '19.0.0'}
packages:
  '@example/ui@2.0.0':
    resolution:
      integrity: sha512-ui
      tarball: 'https://packages.example.test/@example/ui/-/ui-2.0.0.tgz'
  react@18.3.1:
    resolution: {integrity: sha512-react18}
  react@19.0.0:
    resolution: {integrity: sha512-react19}
  file-watcher@1.2.0:
    resolution: {integrity: sha512-watch}
  example-fixture@file:packages/app/fixture:
    resolution: {directory: packages/app/fixture, type: directory}
snapshots:
  '@example/ui@2.0.0(react@18.3.1)':
    dependencies: {react: '18.3.1'}
  '@example/ui@2.0.0(react@19.0.0)':
    dependencies: {react: '19.0.0'}
  react@18.3.1: {}
  react@19.0.0: {}
  file-watcher@1.2.0:
    optional: true
  example-fixture@file:packages/app/fixture: {}
"""


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(WORKSPACE_LOCK)
    (tmp_path / "package.json").write_text(json.dumps({"name": "example-root", "version": "1.0.0"}))
    app = tmp_path / "packages" / "app"
    app.mkdir(parents=True)
    (app / "package.json").write_text(json.dumps({"name": "example-app", "version": "1.0.0"}))
    return tmp_path


def test_pnpm_inventory_preserves_workspaces_and_both_lock_documents(workspace):
    inventory = read_pnpm_lock(workspace)

    assert inventory.warnings == ()
    assert {item.source for item in inventory.source_inputs} == {"pnpm-lock.yaml"}
    packages = {package.key: package for package in inventory.packages}
    assert {
        "npm:example-root@1.0.0",
        "npm:example-app@1.0.0",
        "npm:pnpm@12.26.0",
        "npm:@pnpm/exe.darwin-arm64@12.26.0",
        "npm:@example/ui@2.0.0",
        "npm:react@18.3.1",
        "npm:react@19.0.0",
        "npm:file-watcher@1.2.0",
        "npm:example-fixture",
    } == packages.keys()
    assert packages["npm:example-app@1.0.0"].metadata["local_workspace"] is True
    assert packages["npm:example-fixture"].metadata["source_kind"] == "path"
    assert packages["npm:example-fixture"].artifacts == ()
    assert packages["npm:react@18.3.1"].dependency_kind == "transitive"
    assert packages["npm:react@19.0.0"].dependency_kind == "direct"

    ui = packages["npm:@example/ui@2.0.0"]
    assert ui.source_registry == "https://packages.example.test"
    assert len(ui.artifacts) == 1
    assert ui.artifacts[0].url == "https://packages.example.test/@example/ui/-/ui-2.0.0.tgz"
    assert ui.artifacts[0].hash == "sha512-ui"
    assert packages["npm:pnpm@12.26.0"].artifacts[0].hash == "sha512-pnpm"

    edges = {
        (edge.parent_key, edge.child_key, edge.dependency_kind, edge.groups)
        for edge in inventory.dependency_edges
    }
    assert edges == {
        (None, "npm:pnpm@12.26.0", "direct", ("package-manager",)),
        ("npm:pnpm@12.26.0", "npm:@pnpm/exe.darwin-arm64@12.26.0", "transitive", ("optional",)),
        ("npm:example-root@1.0.0", "npm:example-app@1.0.0", "direct", ()),
        ("npm:example-root@1.0.0", "npm:@example/ui@2.0.0", "direct", ("dev",)),
        ("npm:example-root@1.0.0", "npm:file-watcher@1.2.0", "direct", ("optional",)),
        ("npm:example-app@1.0.0", "npm:@example/ui@2.0.0", "direct", ()),
        ("npm:example-app@1.0.0", "npm:example-fixture", "direct", ()),
        ("npm:example-app@1.0.0", "npm:react@19.0.0", "direct", ()),
        ("npm:@example/ui@2.0.0", "npm:react@18.3.1", "transitive", ()),
        ("npm:@example/ui@2.0.0", "npm:react@19.0.0", "transitive", ()),
    }
    assert all(edge.evidence for edge in inventory.dependency_edges)


def test_vet_uses_pnpm_inventory_for_package_policy(workspace, monkeypatch):
    policy = workspace / "policy.toml"
    policy.write_text("[malware]\nenabled = true\n")
    expected = read_pnpm_lock(workspace)
    query = Mock(return_value=[])
    monkeypatch.setattr("ca9.scanner.query_osv_batch", query)
    monkeypatch.setenv("CA9_CACHE_DIR", str(workspace / "cache"))

    result = CliRunner().invoke(
        main,
        [
            "vet",
            "--repo",
            str(workspace),
            "--policy",
            str(policy),
            "--offline",
            "--malware-query",
            "-f",
            "json",
        ],
    )

    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["inventory"]["summary"] == expected.summary()
    assert report["inventory"]["source_inputs"][0]["source"] == "pnpm-lock.yaml"
    assert any(
        finding["signal_type"] == "untrusted_registry"
        and finding["package_key"] == "npm:@example/ui@2.0.0"
        for finding in report["findings"]
    )
    query.assert_called_once()
    assert query.call_args.kwargs["ecosystem"] == "npm"
    assert query.call_args.kwargs["offline"] is True
    assert {tuple(package) for package in query.call_args.args[0]} == {
        ("@example/ui", "2.0.0"),
        ("@pnpm/exe.darwin-arm64", "12.26.0"),
        ("file-watcher", "1.2.0"),
        ("pnpm", "12.26.0"),
        ("react", "18.3.1"),
        ("react", "19.0.0"),
    }


def test_pnpm_occurrences_survive_mixed_inventory(workspace):
    (workspace / "requirements.txt").write_text("requests==2.32.5\n")
    pnpm = read_pnpm_lock(workspace)

    inventory = build_inventory(workspace)

    assert any(package.key == "pypi:requests@2.32.5" for package in inventory.packages)
    ui_occurrences = {
        package.metadata["lock_occurrence_id"]
        for package in inventory.packages
        if package.key == "npm:@example/ui@2.0.0"
    }
    assert len(ui_occurrences) == 2
    assert set(pnpm.dependency_edges).issubset(inventory.dependency_edges)


def test_unresolved_pnpm_edge_does_not_guess_a_package_version(workspace):
    content = WORKSPACE_LOCK.replace(
        "dependencies: {react: '18.3.1'}", "dependencies: {react: '18.3.2'}"
    )
    (workspace / "pnpm-lock.yaml").write_text(content)

    inventory = build_inventory(workspace)

    assert any(
        "unresolved dependency" in warning and "react" in warning for warning in inventory.warnings
    )
    assert any(package.key == "npm:react@18.3.1" for package in inventory.packages)
    assert not any(
        edge.parent_key == "npm:@example/ui@2.0.0" and edge.child_version in {"18.3.1", "18.3.2"}
        for edge in inventory.dependency_edges
    )
    assert any(
        edge.parent_key == "npm:@example/ui@2.0.0" and edge.child_version == "19.0.0"
        for edge in inventory.dependency_edges
    )


def test_pnpm_file_dependency_on_workspace_is_classified_as_workspace(workspace):
    fixture = workspace / "packages/app/fixture"
    fixture.mkdir()
    (fixture / "package.json").write_text('{"name": "example-fixture"}')
    lock = workspace / "pnpm-lock.yaml"
    lock.write_text(
        WORKSPACE_LOCK.replace(
            "packages:\n  '@example/ui", "  packages/app/fixture: {}\npackages:\n  '@example/ui"
        )
    )

    inventory = build_inventory(workspace)

    assert inventory.warnings == ()
    occurrence = next(
        package
        for package in inventory.packages
        if package.metadata.get("pnpm_snapshot_key") == "example-fixture@file:packages/app/fixture"
    )
    assert occurrence.metadata["source_kind"] == "workspace"
    assert occurrence.metadata["source_path"] == "packages/app/fixture"


@pytest.mark.parametrize(
    "lockfile",
    [
        "lockfileVersion: '9.0'\npackages: [\n",
        "lockfileVersion: '9.0'\npackages: {}\npackages: {}\n",
        "lockfileVersion: '6.0'\npackages: {}\n",
    ],
    ids=("invalid-yaml", "duplicate-key", "unsupported-version"),
)
def test_pnpm_read_failure_survives_fallback_inventory(tmp_path, lockfile):
    (tmp_path / "pnpm-lock.yaml").write_text(lockfile)
    (tmp_path / "requirements.txt").write_text("requests==2.32.5\n")

    result = CliRunner().invoke(main, ["vet", "--repo", str(tmp_path), "--offline", "-f", "json"])

    report = json.loads(result.output)
    assert report["summary"]["packages"] == 1
    assert any("pnpm-lock.yaml" in warning for warning in report["inventory"]["warnings"])
