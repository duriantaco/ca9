from ca9.review.lock_diff import diff_locked_packages, parse_dependency_file


def test_pnpm_lock_reads_all_documents_and_preserves_distinct_pins():
    lockfile = """\
---
lockfileVersion: '9.0'
packages:
  shared@1.0.0:
    resolution: {integrity: sha512-first}
---
lockfileVersion: '9.0'
packages:
  shared@1.0.0:
    resolution: {integrity: sha512-second}
  workspace-lib@2.0.0:
    resolution: {integrity: sha512-workspace}
"""
    base, base_warnings = parse_dependency_file("pnpm-lock.yaml", lockfile)
    head, head_warnings = parse_dependency_file(
        "pnpm-lock.yaml", lockfile.replace("workspace-lib@2.0.0", "workspace-lib@2.1.0")
    )

    assert base_warnings == head_warnings == []
    assert [(package.name, package.version, package.integrity) for package in base] == [
        ("shared", "1.0.0", "sha512-first"),
        ("shared", "1.0.0", "sha512-second"),
        ("workspace-lib", "2.0.0", "sha512-workspace"),
    ]
    assert diff_locked_packages(base, head) == [
        {
            "ecosystem": "npm",
            "name": "workspace-lib",
            "old": "2.0.0",
            "new": "2.1.0",
            "lockfile": "pnpm-lock.yaml",
            "integrity": "sha512-workspace",
        }
    ]


def test_pnpm_lock_reports_malformed_later_document():
    packages, warnings = parse_dependency_file(
        "pnpm-lock.yaml",
        """\
---
lockfileVersion: '9.0'
packages:
  shared@1.0.0:
    resolution: {integrity: sha512-first}
---
lockfileVersion: '9.0'
packages: {
""",
    )

    assert packages == []
    assert len(warnings) == 1
    assert warnings[0].startswith("pnpm-lock.yaml: invalid YAML")
