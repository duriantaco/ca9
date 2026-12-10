from ca9.analyzers.npm_runtime import local_runtime_module_paths, reachable_typescript
from ca9.review.npm_entrypoints import resolve_manifest_entrypoints


def test_reaches_typescript_from_exports_and_install_hooks():
    manifest = {
        "exports": {".": {"types": "./types.ts", "default": "./entry.mts"}},
        "scripts": {"postinstall": "node scripts/start.cjs"},
    }
    files = {
        "entry.mts": "export { label } from './label.ts';",
        "label.ts": "export const label: string = 'example';",
        "scripts/start.cjs": "require('./setup');",
        "scripts/setup/index.js": "require('../install.cts');",
        "scripts/install.cts": "module.exports = 1;",
        "types.ts": "export type Label = string;",
        "unused.ts": "export const internal = 2;",
    }
    roots = resolve_manifest_entrypoints(manifest, "", set(files), {"package.json": manifest})

    paths, limited = reachable_typescript(set(files), roots.paths, files.get)

    assert paths == {"entry.mts", "label.ts", "scripts/install.cts"}
    assert not limited


def test_type_only_imports_and_declarations_do_not_add_paths():
    files = dict.fromkeys(
        (
            "types.ts",
            "legacy.cts",
            "inline.mts",
            "ambient.d.ts",
            "value.ts",
            "dynamic.ts",
            "lazy.ts",
        ),
        "",
    )
    files["main.ts"] = """
import type { Label } from './types.ts';
import type Legacy = require('./legacy.cts');
import { type Label as Title } from './inline.mts';
type Dynamic = import('./dynamic.ts').Label;
import './ambient.d.ts';
import { type as runtimeType } from './value.ts';
import(`./lazy.ts`);
"""

    paths, limited = reachable_typescript(set(files), {"main.ts", "ambient.d.ts"}, files.get)

    assert paths == {"main.ts", "value.ts", "lazy.ts"}
    assert not limited


def test_module_references_need_live_code_and_a_local_literal():
    code = """
// import './comment.ts';
/* require('./block-comment.ts'); */
const note = "import('./quoted.ts')";
const template = `export { x } from './template.ts'`;
client.require('./unrelated.ts');
require('./fragment' + '.ts');
require('../../outside.ts');
import('./real.ts');
"""
    files = {
        f"app/{name}.ts"
        for name in (
            "comment",
            "block-comment",
            "quoted",
            "template",
            "unrelated",
            "fragment",
            "real",
        )
    }
    files.add("outside.ts")

    assert list(local_runtime_module_paths(code, "app/main.js", files)) == ["app/real.ts"]


def test_graph_terminates_on_cycles_and_reports_its_file_cap():
    files = {
        "main.js": "require('./middle.js');",
        "middle.js": "require('./main.js'); import('./end.ts');",
        "end.ts": "export const x = 1;",
    }

    assert reachable_typescript(set(files), {"main.js"}, files.get, max_files=2) == (set(), True)
    assert reachable_typescript(set(files), {"main.js"}, files.get, max_files=3) == (
        {"end.ts"},
        False,
    )
