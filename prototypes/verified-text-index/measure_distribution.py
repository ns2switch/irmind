#!/usr/bin/env python3
"""Reproduce the full IRMind executable with the optional Tantivy prototype."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '.github' / 'scripts'))
from build_release_binaries import PLATFORMS, build_env, cargo_build, mcp_release_inputs, staged_tree  # noqa: E402
from native_mapping.build_inputs import prepare  # noqa: E402

EXPECTED_INPUTS = '2676cf332c27b3fbdca501fecd20af4b73722d74d5638d6db2eb597b394b6525'


def measure(source, target, settings, target_name, name):
    features = ['-p', 'irmind', '--features', 'prototype-distribution-index']
    binary = cargo_build(source, target, settings, target_name, name, features)
    digest = hashlib.sha256()
    with binary.open('rb') as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    versions = []
    for _ in range(3):
        start = time.monotonic()
        output = subprocess.check_output([binary, '--version'], text=True).strip()
        versions.append(round((time.monotonic() - start) * 1000, 3))
        if output != 'irmind 0.8.4':
            raise SystemExit('unexpected IRMind version')
    return {'sha256': digest.hexdigest(), 'size': binary.stat().st_size,
            'version_start_ms': versions}


def build(checkout, commit, destination, manifest_dir):
    system, architecture, triple = PLATFORMS[destination]
    if system != sys.platform or architecture.casefold() != platform.machine().casefold():
        raise SystemExit('use the native release target')
    name = 'irmind.exe' if system == 'win32' else 'irmind'
    env = build_env(destination) | {
        'IRMIND_NATIVE_MAPPING_REQUIRE_V2': '1',
        'IRMIND_NATIVE_MAPPING_MANIFEST_DIR': str(manifest_dir),
    }
    for variable in ('RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'):
        env.pop(variable, None)
    if system == 'darwin':
        with staged_tree(str(checkout), commit, 'irmind-macos-release-v1') as source:
            cargo = source.parent / 'cargo-home'
            target = source.parent / 'target'
            remaps = {source: '/canonical/workspace', cargo: '/canonical/cargo_home', target: '/canonical/target'}
            env.update(CARGO_HOME=str(cargo), CARGO_ENCODED_RUSTFLAGS='\x1f'.join(
                f'--remap-path-prefix={path}={alias}' for path, alias in remaps.items()))
            return measure(source, target, env, triple, name)
    env.update(CARGO_PROFILE_RELEASE_LTO='thin', CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1')
    if system == 'linux':
        with mcp_release_inputs(str(checkout), commit, env) as embedded:
            return measure(checkout, checkout / 'target', embedded, triple, name)
    return measure(checkout, checkout / 'target', env, triple, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=PLATFORMS)
    parser.add_argument('manifest', type=Path)
    options = parser.parse_args()
    if hashlib.sha256(options.manifest.read_bytes()).hexdigest() != EXPECTED_INPUTS:
        raise SystemExit('unexpected v0.8.4 mapping inputs')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    with tempfile.TemporaryDirectory(prefix='ir-text-', dir=os.environ.get('RUNNER_TEMP')) as scratch:
        directory = Path(scratch).resolve()
        manifests = directory / 'mapping-inputs'
        manifests.mkdir()
        prepare(options.manifest, manifests)
        git = ['git', '-c', 'core.longpaths=true', '-c', 'core.autocrlf=false', 'worktree']
        outputs = []
        for label in ('first', 'different-second'):
            checkout = directory / label
            subprocess.run([*git, 'add', '--detach', checkout, commit], cwd=ROOT, check=True)
            try:
                outputs.append(build(checkout, commit, options.platform, manifests))
            finally:
                subprocess.run([*git, 'remove', '--force', checkout], cwd=ROOT, check=True)
    first, second = outputs
    identical = (first['sha256'], first['size']) == (second['sha256'], second['size'])
    result = {'platform': options.platform, 'commit': commit, 'outputs': outputs,
              'reproduced': identical}
    encoded = json.dumps(result, indent=2, sort_keys=True) + '\n'
    Path('irmind-prototype-distribution.json').write_text(encoded, encoding='utf-8')
    print(encoded, end='')
    if not identical:
        raise SystemExit('The independent full release executables differ')


if __name__ == '__main__':
    main()
