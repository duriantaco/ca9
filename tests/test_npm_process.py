import pytest

from ca9.analyzers.npm_process import local_process_script_paths

_IMPORTS = """\
import { execFileSync as launch } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
"""
_LOCAL_SCRIPT = """\
const folder = path.dirname(fileURLToPath(import.meta.url));
const filename = 'helpers/generate.js';
const script = path.join(folder, filename);
"""
_SHIPPED = {"package/tools/helpers/generate.js"}


@pytest.mark.parametrize(
    "source",
    [
        "launch(process.execPath, [script]);",
        "const platformRuntime = isWindows ? 'bun.exe' : 'bun';\n"
        "const runtime = path.join(toolCache, platformRuntime);\n"
        "launch(runtime, [script, '--format=json']);",
        "function prepare() {\n"
        "  if (shouldPrepare) { launch(process.execPath, [script]); }\n"
        "}\n"
        "prepare();",
    ],
)
def test_resolves_only_the_script_argument_passed_to_a_js_runtime(source):
    paths = local_process_script_paths(
        _IMPORTS + _LOCAL_SCRIPT + source, "package/tools/install.mjs", _SHIPPED
    )

    assert list(paths) == ["package/tools/helpers/generate.js"]


@pytest.mark.parametrize(
    "source",
    [
        "// launch(process.execPath, [script]);",
        '"launch(process.execPath, [script]);";',
        "another.launch(process.execPath, [script]);",
        "function generate(launch) { launch(process.execPath, [script]); }",
        "function generate(script) { launch(process.execPath, [script]); }",
        "function dormant() { launch(process.execPath, [script]); }",
        "function dormant() { launch(process.execPath, [script]); }\nfunction other() { dormant(); }",
        "const dormant = () => {\n  launch(process.execPath, [script]);\n};",
        "const dormant = () =>\n  launch(process.execPath, [script]);",
        "const { launch } = helper; launch(process.execPath, [script]);",
        "if (enabled) { function prepare() { launch(process.execPath, [script]); } }\nprepare();",
        "launch('echo', [script]);",
        "launch(process.execPath, ['unrelated.js', script]);",
        "path.join = otherJoin; launch(process.execPath, [script]);",
    ],
)
def test_unrelated_calls_and_shadowed_bindings_do_not_select_a_script(source):
    paths = local_process_script_paths(
        _IMPORTS + _LOCAL_SCRIPT + source, "package/tools/install.mjs", _SHIPPED
    )

    assert list(paths) == []


def test_script_missing_from_archive_does_not_resolve():
    paths = local_process_script_paths(
        _IMPORTS + _LOCAL_SCRIPT + "launch(process.execPath, [script]);",
        "package/tools/install.mjs",
        set(),
    )

    assert list(paths) == []


def test_paths_outside_the_launchers_directory_do_not_select_a_script():
    source = _IMPORTS + _LOCAL_SCRIPT.replace("helpers/generate.js", "../generate.js")

    paths = local_process_script_paths(
        source + "launch(process.execPath, [script]);",
        "package/tools/install.mjs",
        {"package/generate.js"},
    )

    assert list(paths) == []


def test_script_binding_in_a_sibling_block_does_not_resolve():
    source = _IMPORTS + "if (enabled) {\n" + _LOCAL_SCRIPT + "}\n"

    paths = local_process_script_paths(
        source + "launch(process.execPath, [script]);", "package/tools/install.mjs", _SHIPPED
    )

    assert list(paths) == []
