# SPDX-License-Identifier: AGPL-3.0-only
"""Link the browser fixture against the locked Hub test dependency graph.

The sealed fixture's importer lives under the Hub's tests, not its library.
Reuse the Cargo graph of time_tier1_reader (which uses the same importer) to
avoid another Hub workspace/lockfile or adding a program to the shipped Hub.
"""

import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WANTED = {
    'axum', 'minicbor', 'passband_crypto', 'passband_dag', 'passband_hub',
    'passband_proto', 'serde_json', 'sqlx', 'tempfile', 'tokio',
}


def build(output: Path, events):
    crates = {}
    dependency_dirs = set()
    link_paths = set()
    success = False
    for line in events:
        event = json.loads(line)
        if event['reason'] == 'build-finished':
            success = event['success']
        if event['reason'] == 'build-script-executed':
            link_paths.update(event['linked_paths'])
        if event['reason'] != 'compiler-artifact':
            continue
        name = event['target']['name'].replace('-', '_')
        for filename in event['filenames']:
            path = Path(filename)
            if path.suffix in {'.rlib', '.rmeta', '.so', '.dylib'}:
                dependency_dirs.update((path.parent, path.resolve().parent))
            if name in WANTED and path.suffix == '.rlib':
                if name == 'tokio' and 'rt-multi-thread' not in event['features']:
                    continue  # proc-macro graph's host Tokio is not our runtime
                if name == 'serde_json':
                    # No JSON type is shared with the Hub; host and target
                    # builds can have the same features in a native build.
                    crates[name] = min(crates.get(name, path.resolve()), path.resolve())
                    continue
                if crates.setdefault(name, path.resolve()) != path.resolve():
                    raise RuntimeError(f'ambiguous artifact for {name}')
    if not success or crates.keys() != WANTED:
        raise RuntimeError(f'Hub example did not build: missing {WANTED - crates.keys()}')
    flags = ['rustc', '--edition=2024', '--crate-name=passband_web_fixture']
    for name, path in sorted(crates.items()):
        flags += ['--extern', f'{name}={path}']
    for path in sorted(dependency_dirs):
        flags += ['-L', f'dependency={path}']
    for path in sorted(link_paths):
        flags += ['-L', path]
    subprocess.run(
        flags + [str(Path(__file__).with_name('fixture.rs')), '-o', str(output)],
        cwd=ROOT, env={**os.environ, 'CARGO_MANIFEST_DIR': str(ROOT / 'crates/passband-hub')},
        check=True,
    )


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: build-fixture.py OUTPUT < cargo-artifacts.jsonl')
    build(Path(sys.argv[1]).resolve(), sys.stdin)
