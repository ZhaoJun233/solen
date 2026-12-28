#!/usr/bin/env python3
"""Verify ordinary Cargo artifacts and the explicitly selected channel suites separately."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


IMPORTS = {
    'solen_server': ('prepare_server_with_synthetic_feishu', 'prepare_server_with_synthetic_qq'),
    'solen_channels': ('feishu::SyntheticApi', 'qq_official::SyntheticApi'),
}


def check_results(log):
    # Cargo can force ANSI styling even when CI pipes output through tee.
    log = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', log)
    sections = re.split(r'(?m)^\s*Running tests[/\\](\w+)\.rs\s', log)
    for target, minimum in [('e2e_phase3b_feishu', 9), ('e2e_phase3b_qq_official', 7)]:
        reports = [body for name, body in zip(sections[1::2], sections[2::2]) if name == target]
        if len(reports) != 1:
            raise SystemExit(f'Expected exactly one run of {target}')
        result = re.search(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored;', reports[0])
        if not result or int(result[1]) < minimum:
            raise SystemExit(f'Expected at least {minimum} passing tests in {target}')
        print(f'{target}: {result[1]} passed')


def check_graph(flags):
    build = subprocess.run(['cargo', 'check', '--workspace', '--locked', '--offline',
                            '--message-format=json', *flags], check=True,
                           stdout=subprocess.PIPE, encoding='utf-8')
    artifacts = {}
    for event in map(json.loads, build.stdout.splitlines()):
        if event['reason'] != 'compiler-artifact' or event['target']['name'] not in IMPORTS:
            continue
        name = event['target']['name']
        if 'test-support' in event['features']:
            raise SystemExit(f'{name} unexpectedly enabled test-support')
        metadata, = [Path(path) for path in event['filenames'] if path.endswith('.rmeta')]
        artifacts[name] = metadata
    with tempfile.TemporaryDirectory() as tmp:
        for name, symbols in IMPORTS.items():
            metadata = artifacts[name]
            for symbol in symbols:
                path = f'{name}::{symbol}'
                result = subprocess.run([
                    'rustc', '--edition=2024', '--crate-type=lib', '--emit=metadata',
                    '--error-format=short', '--extern', f'{name}={metadata}',
                    '-L', f'dependency={metadata.parent}', '--out-dir', tmp, '-'],
                    input=f'use {path};', capture_output=True, encoding='utf-8', check=False)
                if result.returncode != 1 or f'error[E0432]: unresolved import `{path}`' not in result.stderr:
                    raise SystemExit(f'Expected E0432 for {path}: {result.stderr}')
                print(f'{path}: rejected (E0432)')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--results']:
        check_results(Path(sys.argv[2]).read_text(encoding='utf-8'))
    else:
        check_graph(sys.argv[1:])
