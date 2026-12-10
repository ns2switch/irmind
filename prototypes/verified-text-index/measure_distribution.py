#!/usr/bin/env python3
"""Measure optional prototype linkage in the full IRMind release executable."""

import argparse
import hashlib
import json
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
    outputs = {}
    for variant, features in [('baseline', []), ('tantivy', ['--features', 'prototype-distribution-index'])]:
        binary = cargo_build(source, target, settings, target_name, name, ['-p', 'irmind', *features])
        checksum = hashlib.sha256()
        with binary.open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                checksum.update(block)
        digest = checksum.hexdigest()
        versions = []
        for _ in range(3):
            start = time.monotonic()
            output = subprocess.check_output([binary, '--version'], text=True).strip()
            versions.append(round((time.monotonic() - start) * 1000, 3))
            if output != 'irmind 0.8.4':
                raise SystemExit('unexpected IRMind version')
        outputs[variant] = {'sha256': digest, 'size': binary.stat().st_size, 'version_start_ms': versions}
    return outputs


def builds(commit, destination, manifest_dir):
    system, architecture, triple = PLATFORMS[destination]
    if system != sys.platform or architecture.casefold() != platform.machine().casefold():
        raise SystemExit('use the native release target')
    name = 'irmind.exe' if system == 'win32' else 'irmind'
    env = build_env(destination) | {
        'IRMIND_NATIVE_MAPPING_REQUIRE_V2': '1',
        'IRMIND_NATIVE_MAPPING_MANIFEST_DIR': str(manifest_dir),
    }
    if system == 'darwin':
        with staged_tree(str(ROOT), commit, 'irmind-macos-release-v1') as source:
            cargo = source.parent / 'cargo-home'
            target = source.parent / 'target'
            remaps = {source: '/canonical/workspace', cargo: '/canonical/cargo_home', target: '/canonical/target'}
            env.update(CARGO_HOME=str(cargo), CARGO_ENCODED_RUSTFLAGS='\x1f'.join(
                f'--remap-path-prefix={path}={alias}' for path, alias in remaps.items()))
            return measure(source, target, env, triple, name)
    env.update(CARGO_PROFILE_RELEASE_LTO='thin', CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1')
    if system == 'linux':
        with mcp_release_inputs(str(ROOT), commit, env) as embedded:
            return measure(ROOT, ROOT / 'target', embedded, triple, name)
    return measure(ROOT, ROOT / 'target', env, triple, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=PLATFORMS)
    parser.add_argument('manifest', type=Path)
    options = parser.parse_args()
    if hashlib.sha256(options.manifest.read_bytes()).hexdigest() != EXPECTED_INPUTS:
        raise SystemExit('unexpected v0.8.4 mapping inputs')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    with tempfile.TemporaryDirectory(prefix='irmind-benchmark-mapping-') as scratch:
        prepare(options.manifest, Path(scratch))
        outputs = builds(commit, options.platform, Path(scratch))
    result = {'platform': options.platform, 'commit': commit, 'outputs': outputs,
              'linked_delta_bytes': outputs['tantivy']['size'] - outputs['baseline']['size']}
    encoded = json.dumps(result, indent=2, sort_keys=True) + '\n'
    Path('irmind-prototype-distribution.json').write_text(encoded, encoding='utf-8')
    print(encoded, end='')


if __name__ == '__main__':
    main()
