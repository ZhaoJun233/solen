"""Offline checks for the repository's deliberately limited YAML dialect."""
import json
from pathlib import Path
import re
import unittest

GITHUB = Path(__file__).resolve().parents[1] / '.github'
WORKFLOWS = GITHUB / 'workflows'
READ = {'contents': 'read'}
PACKAGE = READ | {'packages': 'write'}
JOBS = {
    'ci': {'rust': (READ, 45), 'rust-windows': (READ, 45), 'frontend': (READ, 45),
           'contracts': (READ, 10), 'audit': (READ, 10), 'workflow-lint': (READ, 10),
           'deploy': (READ, 60), 'deploy-arm64': (READ, 60), 'ledger': ({}, 5)},
    'release': {'validate': (READ | {'actions': 'read'}, 10), 'build-static': (READ, 90),
                'verify-release-bundle': ({}, 10), 'verify-ghcr': (READ, 75),
                'publish-ghcr': (PACKAGE, 75), 'ghcr-manifest': (PACKAGE, 15),
                'publish-release': ({'contents': 'write'}, 15)},
    'release-dryrun': {'musl-static': (READ, 90)},
    'ci-diagnostics': {'summarize': (READ | {'actions': 'read', 'checks': 'write',
                                            'issues': 'write', 'pull-requests': 'write'}, 10)},
}
GROUPS = {
    'ci': 'ci-${{ github.event_name }}-${{ github.event.pull_request.number || github.run_id }}',
    'release': "release-${{ github.event_name }}-${{ github.event_name == 'push' && github.ref || github.run_id }}",
    'release-dryrun': 'release-dryrun-${{ github.event_name }}-${{ github.run_id }}',
    'ci-diagnostics': 'ci-diagnostics-${{ github.event_name }}-${{ github.event.workflow_run.head_sha || github.run_id }}',
}
CONCURRENCY = {name: {'group': group, 'cancel-in-progress':
                      "${{ github.event_name == 'pull_request' }}" if name == 'ci' else 'false'}
               for name, group in GROUPS.items()}
ACTION = re.compile(r'([\w.-]+/[\w.-]+(?:/[\w./-]+)?)@([0-9a-f]{40})', re.ASCII)
VERSION = re.compile(r'# v\d+(?:\.\d+\.\d+)?', re.ASCII)
CACHE = 'Swatinem/rust-cache'
MUSL_KEY = 'musl-1.95.0-${{ matrix.target }}'


def read_yaml(path):
    text = path.read_bytes().decode('utf-8')
    if text.startswith('\ufeff') or '\r' in text:
        raise ValueError(f'{path}: expected UTF-8 without BOM and LF endings')
    return text


class ActionRef(str):
    """Keep the version comment attached to its own uses field."""

    def __new__(cls, value, comment):
        result = super().__new__(cls, value)
        result.comment = comment
        return result


def split_comment(value):
    if value.startswith(("'", '"')):
        match = re.fullmatch(r'''('(?:[^']|'')*'|"(?:[^"\\]|\\.)*")(?:\s+(#.*))?''', value)
        if not match:
            raise ValueError(f'invalid quoted scalar: {value}')
        return match[1], match[2] or ''
    body, _, comment = value.partition(' #')
    return body.rstrip(), '#' + comment if comment else ''


def insert(mapping, key, value):
    if key in mapping or not re.fullmatch(r'[\w.-]+', key):
        raise ValueError(f'duplicate or unsupported key: {key}')
    mapping[key] = value


def scalar(value):
    if value.startswith('"'):
        return json.loads(value)
    if value.startswith("'"):
        if not re.fullmatch(r"'(?:[^']|'')*'", value):
            raise ValueError(f'invalid string: {value}')
        return value[1:-1].replace("''", "'")
    if value.startswith(('{', '[')):
        # Only flat flow collections occur in the matrix, triggers and needs.
        if value[-1] != {'{': '}', '[': ']'}[value[0]]:
            raise ValueError(f'invalid collection: {value}')
        items = value[1:-1].split(',') if value[1:-1].strip() else []
        if value.startswith('['):
            return [scalar(item.strip()) for item in items]
        result = {}
        for item in items:
            key, content = item.split(': ', 1)
            insert(result, key.strip(), scalar(content.strip()))
        return result
    if not value or value.startswith(('!', '&', '*', '|', '>')) or ': ' in value:
        raise ValueError(f'unsupported scalar: {value}')
    return value


def block_text(lines, marker):
    if not any(line.strip() for line in lines):
        raise ValueError('empty block')
    text = ''
    for i, line in enumerate(lines):
        text += line
        following = lines[i + 1] if i + 1 < len(lines) else ''
        if marker[0] == '>' and line and not line.startswith(' ') and not following.startswith(' '):
            if following:
                text += ' '
                continue
            if any(item for item in lines[i + 1:]):
                continue
        text += '\n'
    if marker.endswith('+'):
        return text
    return text.rstrip('\n') + ('' if marker.endswith('-') else '\n')


def parse_yaml(text):
    """Parse two-space block maps/lists. Reject unknown structure instead of skipping it."""
    lines = text.splitlines()
    tokens = []
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        indent = len(line) - len(line.lstrip(' '))
        if indent % 2 or line[indent] == '\t':
            raise ValueError(f'bad indentation at line {index}')
        body = line.strip()
        if body.startswith('- '):
            tokens.append((indent, '-', None))
            indent += 2
            body = body[2:]
            if not re.match(r'[\w.-]+:(?: |$)', body):
                tokens.append((indent, None, scalar(split_comment(body)[0])))
                continue
        key, sep, raw = body.partition(':')
        if not sep or (raw and not raw.startswith(' ')):
            raise ValueError(f'invalid mapping at line {index}')
        raw = raw.strip()
        raw, comment = ('', raw) if raw.startswith('#') else split_comment(raw)
        if re.fullmatch(r'[|>][+-]?', raw):
            block = []
            while index < len(lines):
                part = lines[index]
                if part.strip() and not part.startswith(' ' * (indent + 2)):
                    break
                block.append(part[indent + 2:])
                index += 1
            if next((s for s in block if s.strip()), '').startswith((' ', '\t')):
                raise ValueError(f'unexpected block indentation for {key}')
            value = block_text(block, raw)
        else:
            value = scalar(raw) if raw else None
        if key == 'uses' and isinstance(value, str):
            value = ActionRef(value, comment)
        tokens.append((indent, key, value))

    def parse(index, depth):
        if index >= len(tokens) or tokens[index][0] != depth:
            raise ValueError(f'expected indentation {depth} at token {index}')
        if tokens[index][1] is None:
            return tokens[index][2], index + 1
        result = [] if tokens[index][1] == '-' else {}
        while index < len(tokens) and tokens[index][0] >= depth:
            level, key, value = tokens[index]
            if level != depth or key is None or (key == '-') != isinstance(result, list):
                raise ValueError(f'unexpected structure at token {index}: {key}')
            index += 1
            if value is None and index < len(tokens) and tokens[index][0] > depth:
                value, index = parse(index, depth + 2)
            if key == '-':
                result.append(value)
            else:
                insert(result, key, value)
        return result, index

    result, end = parse(0, 0)
    if end != len(tokens) or not isinstance(result, dict):
        raise ValueError('expected document mapping')
    return result


def require(mapping, *keys):
    if not isinstance(mapping, dict) or any(mapping.get(k) is None for k in keys):
        raise ValueError(f'expected mapping with {keys}')


def parse_workflow(text):
    doc = parse_yaml(text)
    require(doc, 'on', 'permissions', 'concurrency', 'jobs')
    require(doc['concurrency'], 'group', 'cancel-in-progress')
    if not isinstance(doc['permissions'], dict):
        raise ValueError('expected explicit permission map')
    jobs = doc['jobs']
    if not isinstance(jobs, dict) or not jobs:
        raise ValueError('expected jobs')
    for job in jobs.values():
        require(job, 'runs-on', 'permissions', 'timeout-minutes', 'steps')
        if not isinstance(job['permissions'], dict) or not isinstance(job['runs-on'], str):
            raise ValueError('expected job permission map and runner')
        if not isinstance(job['steps'], list) or not job['steps']:
            raise ValueError('expected steps')
        for step in job['steps']:
            require(step)
            keys = step.keys() & {'uses', 'run'}
            if len(keys) != 1 or not isinstance(value := step[keys.pop()], str) or not value.strip():
                raise ValueError('expected exactly one non-empty uses or run')
            for key in ('with', 'env'):
                if key in step:
                    require(step[key])
    return doc


def actions(job, name):
    return [s for s in job['steps'] if s.get('uses', '').partition('@')[0] == name]


def scripts(job):
    return '\n'.join(s['run'] for s in job['steps'] if 'run' in s)


def action_pins(documents):
    pins = {}
    for doc in documents:
        for job in doc['jobs'].values():
            for step in job['steps']:
                if 'uses' not in step:
                    continue
                ref = step['uses']
                match = ACTION.fullmatch(ref)
                if not match or not VERSION.fullmatch(ref.comment):
                    raise ValueError(f'invalid action pin or version: {ref} {ref.comment}')
                name, sha = match.groups()
                if pins.setdefault(name.lower(), sha) != sha:
                    raise ValueError(f'SHA drift for {name}')
                if name.lower() == 'actions/checkout' and step.get('with', {}).get('persist-credentials') != 'false':
                    raise ValueError('checkout must disable persist-credentials')
    return pins


def workflows():
    return {name: parse_workflow(read_yaml(WORKFLOWS / f'{name}.yml')) for name in JOBS}


def concurrency(name, event, run_id, *, pr=None, ref='refs/heads/main', sha=None):
    # Evaluate only the frozen expressions, never arbitrary workflow code.
    values = {'github.event_name': event, 'github.run_id': run_id,
              'github.event.pull_request.number || github.run_id': pr or run_id,
              'github.event.workflow_run.head_sha || github.run_id': sha or run_id,
              "github.event_name == 'push' && github.ref || github.run_id": ref if event == 'push' else run_id,
              "github.event_name == 'pull_request'": event == 'pull_request'}
    config = CONCURRENCY[name]
    group = re.sub(r'\$\{\{ (.*?) \}\}', lambda m: str(values[m[1]]), config['group'])
    cancel = config['cancel-in-progress']
    return group, False if cancel == 'false' else values[cancel[4:-3]]


class ParserTests(unittest.TestCase):
    sample = '''on: [push]
permissions: {}
concurrency:
  group: test
  cancel-in-progress: false
jobs:
  example:
    permissions:
      contents: read
    timeout-minutes: 5
    runs-on: ubuntu-latest
    steps:
      - name: "one # two"
        run: echo hello
'''

    def test_inline_and_block_permissions_and_quotes(self):
        doc = parse_workflow(self.sample)
        self.assertEqual(doc['permissions'], {})
        job = doc['jobs']['example']
        self.assertEqual(job['permissions'], READ)
        self.assertEqual(job['steps'], [{'name': 'one # two', 'run': 'echo hello'}])
        self.assertEqual(parse_yaml("run: 'echo ''a # b''' # note"), {'run': "echo 'a # b'"})

    def test_literal_and_folded_bodies(self):
        for marker in ('|', '|-', '|+', '>', '>-', '>+'):
            with self.subTest(marker=marker):
                body = marker + '\n          echo first\n          echo ${{ bad }}\n\n'
                doc = parse_workflow(self.sample.replace('echo hello\n', body))
                suffix = {'-': '', '+': '\n\n'}.get(marker[-1], '\n')
                separator = ' ' if marker.startswith('>') else '\n'
                self.assertEqual(scripts(doc['jobs']['example']),
                                 'echo first' + separator + 'echo ${{ bad }}' + suffix)

    def test_reject_missing_or_ambiguous_structure(self):
        for before, after in [('permissions: {}', ''), ('    timeout-minutes: 5', ''),
                              ('run: echo hello', 'run: |'), ('run: echo hello', 'id: missing'),
                              ('run: echo hello', 'run: |\n           echo overindented'),
                              ('run: echo hello', 'run: a\n        run: b'),
                              ('run: echo hello', 'run: a\n        uses: b'),
                              ('contents: read', 'contents: read\n      contents: write'),
                              ('permissions: {}', 'permissions: {}\npermissions: {}'),
                              ('    steps:', '     steps:'), ('    steps:', '      steps:'),
                              ('    steps:', '\tsteps:'), ('run: echo hello', 'run: "unfinished')]:
            with self.subTest(after=after), self.assertRaises(ValueError):
                parse_workflow(self.sample.replace(before, after))

    def test_pins_comments_drift_and_credentials(self):
        ref = 'actions/checkout@' + 'a' * 40
        text = self.sample.replace('run: echo hello', f'uses: {ref} # v1\n        with:\n          persist-credentials: false')
        doc = parse_workflow(text)
        self.assertEqual(action_pins([doc]), {'actions/checkout': 'a' * 40})
        for before, after in [('# v1', ''), ('# v1', '# v1.2'), ('a' * 40, 'A' * 40),
                              ('a' * 40, 'b' * 40), ('credentials: false', 'credentials: true')]:
            with self.subTest(after=after), self.assertRaises(ValueError):
                action_pins([doc, parse_workflow(text.replace(before, after))])


class ConcurrencyTests(unittest.TestCase):
    def test_same_pr_cancels(self):
        self.assertEqual([concurrency('ci', 'pull_request', i, pr=7) for i in (1, 2)],
                         [('ci-pull_request-7', True)] * 2)

    def test_different_prs(self):
        self.assertNotEqual(concurrency('ci', 'pull_request', 1, pr=7)[0],
                            concurrency('ci', 'pull_request', 2, pr=8)[0])

    def test_three_main_pushes(self):
        self.assertEqual([concurrency('ci', 'push', i) for i in range(1, 4)],
                         [(f'ci-push-{i}', False) for i in range(1, 4)])

    def test_main_dispatch(self):
        self.assertNotEqual(concurrency('ci', 'workflow_dispatch', 1)[0], concurrency('ci', 'push', 1)[0])

    def test_tag_dispatch(self):
        tag = 'refs/tags/v1.0.0'
        self.assertEqual(concurrency('release', 'push', 1, ref=tag), ('release-push-' + tag, False))
        self.assertEqual(concurrency('release', 'workflow_dispatch', 2, ref=tag),
                         ('release-workflow_dispatch-2', False))

    def test_repeated_diagnostics(self):
        self.assertEqual([concurrency('ci-diagnostics', 'workflow_dispatch', i) for i in (1, 2)],
                         [(f'ci-diagnostics-workflow_dispatch-{i}', False) for i in (1, 2)])


def keys_in(value):
    if isinstance(value, dict):
        yield from value
        for item in value.values():
            yield from keys_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys_in(item)


def check_shell(step, windows):
    body = step['run']
    shell = 'pwsh' if windows else 'bash'
    if '${{' in body or step.get('shell', shell) != shell:
        raise ValueError('unexpected shell or inline workflow expression')
    lines = [s.strip() for s in body.splitlines() if s.strip() and not s.lstrip().startswith('#')]
    if not windows:
        if not lines or lines[0] != 'set -euo pipefail':
            raise ValueError('missing bash strict mode')
        return
    if not lines or lines[0] != "$ErrorActionPreference = 'Stop'":
        raise ValueError('missing PowerShell strict mode')
    check = re.compile(r'if\s*\(\$LASTEXITCODE -ne 0\)\s*\{\s*exit \$LASTEXITCODE\s*\}')
    if not check.search(body):
        raise ValueError('missing native exit check')
    for i, line in enumerate(lines):
        if re.match(r'(?:cargo|cmake|python|git|rustc|cl)(?:\.exe)?\s', line, re.I):
            if i + 1 == len(lines) or not check.fullmatch(lines[i + 1]):
                raise ValueError(f'unchecked native command: {line}')


def check_job(job, permissions, timeout):
    if job['permissions'] != permissions or job['timeout-minutes'] != str(timeout) or not 1 <= timeout <= 90:
        raise ValueError('incorrect permissions or timeout')
    for step in job['steps']:
        if 'run' in step:
            check_shell(step, job['runs-on'].startswith('windows-'))


class ContractSamples(unittest.TestCase):
    def test_job_rejects_unsafe_changes(self):
        job = parse_workflow(ParserTests.sample)['jobs']['example']
        job['steps'] = [{'run': 'set -euo pipefail\necho ok'}]
        check_job(job, READ, 5)
        for patch in [{'permissions': {'contents': 'write'}}, {'timeout-minutes': '0'},
                      {'steps': [{'run': 'echo set -euo pipefail'}]},
                      {'steps': [{'run': 'set -euo pipefail\necho ${{ bad }}'}]}]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                check_job(job | patch, READ, 5)

    def test_windows_exit_checks(self):
        body = "$ErrorActionPreference = 'Stop'\ngit --version\nif ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"
        check_shell({'run': body}, True)
        with self.assertRaises(ValueError):
            check_shell({'run': body + '\ncargo test'}, True)


class WorkflowContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = workflows()
        cls.ci = cls.docs['ci']['jobs']

    def test_permissions_timeouts_concurrency_and_shells(self):
        self.assertEqual({p.name for p in WORKFLOWS.iterdir() if p.suffix in ('.yml', '.yaml')},
                         {name + '.yml' for name in JOBS})
        for name, doc in self.docs.items():
            with self.subTest(workflow=name):
                self.assertEqual(doc['permissions'], {})
                self.assertEqual(doc['concurrency'], CONCURRENCY[name])
                self.assertFalse({'continue-on-error', 'id-token', 'attestations'} & set(keys_in(doc)))
                self.assertEqual(doc['jobs'].keys(), JOBS[name].keys())
                for key, job in doc['jobs'].items():
                    with self.subTest(job=key):
                        check_job(job, *JOBS[name][key])

    def test_action_pins_and_checkout(self):
        pins = action_pins(self.docs.values())
        self.assertIn('actions/checkout', pins)
        self.assertEqual(pins['actions/download-artifact'], '9000827ccba6bdab643e8b6fd33ac0654aef8333')

    def test_contracts_and_triggers(self):
        self.assertFalse({'paths', 'paths-ignore'} & set(keys_in(self.docs['ci']['on'])))
        job = self.ci['contracts']
        self.assertNotIn('token', set(keys_in(job)))
        automation, = actions(job, 'AsterCommunity/aster-automation')
        self.assertEqual(automation['with']['mode'], 'validate-repository')
        self.assertRegex(scripts(job), r'(?m)^python3? (?:-B )?scripts/check-public-repo-hygiene\.py$')

    def test_dispatch_validation_precedes_diagnostics(self):
        job = self.docs['ci-diagnostics']['jobs']['summarize']
        checkout, = actions(job, 'actions/checkout')
        self.assertEqual(checkout['with']['ref'], '${{ github.event.repository.default_branch }}')
        automation, = actions(job, 'AsterCommunity/aster-automation')
        before = job['steps'][:job['steps'].index(automation)]
        guard, = [s for s in before if 'run' in s and '${{ inputs.workflow_run_id }}' in s.get('env', {}).values()]
        self.assertEqual(guard['if'], "github.event_name == 'workflow_dispatch'")
        self.assertIn('"$GITHUB_REF" != refs/heads/main || ! "$WORKFLOW_RUN_ID" =~ ^[1-9][0-9]*$', guard['run'])
        self.assertLess(guard['run'].index('exit 1'), guard['run'].index('gh api'))
        self.assertIn('gh api "repos/$GITHUB_REPOSITORY/actions/runs/$WORKFLOW_RUN_ID"', guard['run'])
        self.assertIn('.repository.full_name == $repo and (.id | tostring) == $id', guard['run'])
        self.assertIn('.name == "CI" and .path == ".github/workflows/ci.yml"', guard['run'])

    def test_cache_writers(self):
        for name, key, condition in (
            ('rust', 'ubuntu-glibc-1.95.0-${{ matrix.variant }}',
             "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}"),
            ('frontend', 'ubuntu-glibc-1.95.0-web', 'false'),
            ('rust-windows', 'windows-msvc-1.95.0-default', 'false'),
        ):
            cache, = actions(self.ci[name], CACHE)
            self.assertEqual(cache['with']['shared-key'], key)
            self.assertEqual(cache['with']['save-if'], condition)
            self.assertNotIn('key', cache['with'])

    def test_channel_suites_are_separate_from_ordinary_graphs(self):
        job = self.ci['rust']
        for entry in job['strategy']['matrix']['include']:
            self.assertNotIn('test-support', entry['flags'])
        probe, = [s for s in job['steps'] if 'check-channel-features.py "${cargo_flags[@]}"' in s.get('run', '')]
        self.assertNotIn('if', probe)
        self.assertEqual(probe['env']['MATRIX_FLAGS'], '${{ matrix.flags }}')
        suite, = [s for s in job['steps'] if 'test-support' in s.get('run', '')]
        self.assertEqual(suite['if'], "matrix.variant == 'default'")
        self.assertIn('cargo test -p solen_server --features test-support --test e2e_phase3b_feishu --test e2e_phase3b_qq_official --locked', suite['run'])
        self.assertIn('check-channel-features.py --results channel-tests.log', suite['run'])

    def test_windows_default_and_symlink_preflight(self):
        job = self.ci['rust-windows']
        self.assertEqual(job['name'], 'Windows Rust Clippy, Tests & Script Guards (default)')
        self.assertEqual(job['runs-on'], 'windows-latest')
        self.assertNotIn('matrix', job.get('strategy', {}))
        self.assertNotIn('RUST_TEST_THREADS', self.docs['ci'].get('env', {}))
        self.assertNotIn('RUST_TEST_THREADS', job.get('env', {}))
        tests, = [s for s in job['steps'] if 'cargo test --workspace --locked --offline' in s.get('run', '')]
        self.assertEqual(tests['env']['RUST_TEST_THREADS'], '2')
        self.assertTrue({'TMPDIR', 'TEMP', 'TMP'} <= tests['env'].keys())
        body = scripts(job)
        self.assertNotRegex(body, r'--(?:no-default-features|features|all-features)\b')
        preflight = body[:body.index('cargo test')]
        self.assertRegex(preflight, r'(?i)(?:-ItemType\s+SymbolicLink|CreateSymbolicLink|os\.symlink)')
        self.assertRegex(preflight, r'Resolve-Path|ResolveLinkTarget|\.resolve\(')

    def test_lint_versions_digests_and_linkage(self):
        job = self.ci['workflow-lint']
        self.assertEqual(job['name'], 'Workflow & Shell Lint')
        body = scripts(job).replace('\\\n', ' ')
        for filename, archive, sha in (
            ('actionlint_1.7.12_linux_amd64.tar.gz', 'actionlint.tar.gz',
             '8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8'),
            ('shellcheck-v0.12.0.linux.x86_64.tar.xz', 'shellcheck.tar.xz',
             '28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754'),
        ):
            verify = f"echo '{sha}  {archive}' | sha256sum -c -"
            self.assertIn(verify, body.splitlines())
            self.assertLess(body.index(filename), body.index(verify))
            self.assertLess(body.index(verify), body.index('tar -x'))
        self.assertRegex(body, r'actionlint"?\s+-shellcheck\s+\S*shellcheck"?')
        self.assertNotRegex(body, r'2154|2337')

    def test_export_before_both_compose_checks(self):
        commands = ['SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"', 'export SOLEN_CONTROL_TOKEN',
                    'docker compose -f deploy/docker-compose.solen.yml config --quiet',
                    'docker compose --profile init -f docker-compose.yml config --quiet']
        step, = [s for s in self.ci['deploy']['steps'] if commands[1] in s.get('run', '').splitlines()]
        self.assertEqual([line for line in step['run'].splitlines() if line in commands], commands)


class DependabotContract(unittest.TestCase):
    def test_only_grouped_actions(self):
        config = parse_yaml(read_yaml(GITHUB / 'dependabot.yml'))
        self.assertEqual(config['version'], '2')
        self.assertNotIn('labels', set(keys_in(config)))
        update, = config['updates']
        self.assertEqual(update['package-ecosystem'], 'github-actions')
        self.assertEqual(update['directory'], '/')
        self.assertEqual(update['groups'], {'github-actions': {'patterns': ['*']}})
        self.assertEqual(update['open-pull-requests-limit'], '1')
        self.assertEqual(update['cooldown']['default-days'], '7')
        self.assertEqual(update['schedule'], {'interval': 'weekly', 'day': 'monday',
                                              'time': '09:00', 'timezone': 'Asia/Shanghai'})
        self.assertEqual(update['commit-message']['prefix'], 'chore(ci)')


if __name__ == '__main__':
    unittest.main()
