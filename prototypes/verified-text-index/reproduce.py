#!/usr/bin/env python3
"""Compare independently compiled prototype linkage with the same signed scanner."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '.github' / 'scripts'))
from build_release_binaries import PLATFORMS, build_env, staged_tree  # noqa: E402


def measure(source, target, env, target_name, feature):
    project = source / 'prototypes' / 'verified-text-index'
    flags = ['--release', '--locked', '--bin', 'signed-parquet-probe', '--features', feature]
    subprocess.run(['cargo', 'build', *flags], cwd=project,
                   env=env | {'CARGO_TARGET_DIR': str(target)}, check=True)
    filename = 'signed-parquet-probe.exe' if sys.platform == 'win32' else 'signed-parquet-probe'
    binary = target / target_name / 'release' / filename
    digest = hashlib.sha256()
    with binary.open('rb') as reader:
        for chunk in iter(lambda: reader.read(1024 * 1024), b''):
            digest.update(chunk)
    return {'size': binary.stat().st_size, 'sha256': digest.hexdigest()}


def trial(commit, destination):
    system, architecture, target_name = PLATFORMS[destination]
    if system != sys.platform or architecture.casefold() != platform.machine().casefold():
        raise SystemExit('destination must use its native runner')
    with staged_tree(str(ROOT), commit, 'irmind-tantivy-repro-v1') as source:
        target = source.parent / 'target'
        env = build_env(destination)
        if system in {'linux', 'win32'}:
            env.update(CARGO_PROFILE_RELEASE_LTO='thin', CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1')
        if system == 'darwin':
            env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join([
                f'--remap-path-prefix={source}=/canonical/workspace',
                f'--remap-path-prefix={target}=/canonical/target',
            ])
        return {'signed_parquet': measure(source, target, env, target_name, 'signed-parquet'),
                'with_tantivy': measure(source, target, env, target_name, 'index-search')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=PLATFORMS)
    parser.add_argument('--output', type=Path, default=Path('prototype-reproducibility.json'))
    options = parser.parse_args()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    first = trial(commit, options.platform)
    second = trial(commit, options.platform)
    result = {'platform': options.platform, 'commit': commit, 'first': first, 'second': second,
              'linked_delta_bytes': first['with_tantivy']['size'] - first['signed_parquet']['size'],
              'equal': first == second, 'artifact': 'standalone signed-parquet prototype'}
    encoded = json.dumps(result, indent=2, sort_keys=True) + '\n'
    options.output.write_text(encoded, encoding='utf-8')
    print(encoded, end='')
    if not result['equal']:
        raise SystemExit('prototype binaries differ across clean builds')


if __name__ == '__main__':
    main()
