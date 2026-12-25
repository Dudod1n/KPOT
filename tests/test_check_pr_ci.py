"""Exercise the CLI against recorded shapes of GitHub responses, without network access."""
import base64
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    'check_pr_ci', Path(__file__).resolve().parents[1] / 'scripts/check_pr_ci.py')
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

BASE, HEAD, MERGE, OTHER = (digit * 40 for digit in 'abcd')
CHECKOUT = 'Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
DOWNLOAD = 'Run actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333'
INSTALL = 'Run rustup toolchain install'


def step(name, enabled=True):
    return {'name': name, 'status': 'completed', 'conclusion': 'success' if enabled else 'skipped'}


class CheckPrTests(unittest.TestCase):
    def setUp(self):
        self.pr = {
            'state': 'open', 'draft': False, 'mergeable': True, 'merge_commit_sha': MERGE,
            'head': {'ref': 'test/example', 'sha': HEAD, 'repo': {'full_name': 'Dudod1n/KPOT'}},
            'base': {'ref': 'dev', 'sha': BASE},
        }
        self.run = {
            'id': 42, 'run_number': 5, 'run_attempt': 2, 'path': '.github/workflows/rust.yml',
            'created_at': '2026-12-25T14:00:00Z', 'run_started_at': '2026-12-25T14:10:00Z',
            'updated_at': '2026-12-25T14:20:00Z',
            'head_sha': HEAD, 'head_branch': 'test/example', 'event': 'push',
            'head_repository': {'full_name': 'Dudod1n/KPOT'},
            'status': 'completed', 'conclusion': 'success',
        }
        self.jobs = [
            {'id': i, 'name': name, 'status': 'completed', 'conclusion': 'success',
             'head_sha': HEAD, 'run_id': 42, 'run_attempt': 2}
            for i, name in enumerate(('relay', 'rust (ubuntu-22.04)', 'rust (windows-latest)'), 1)]
        self.jobs[0]['steps'] = [
            step(CHECKOUT), step(INSTALL),
            step('Check the aarch64 emulator'),
            step('Run cargo test --locked -p krot-udp-proto -p krot-relay --target x86_64-unknown-linux-musl'),
            step('Run cargo test --locked -p krot-udp-proto -p krot-relay --target aarch64-unknown-linux-musl'),
            step('Build the relay for both architectures'),
        ]
        for job in self.jobs[1:]:
            windows = job['name'] == 'rust (windows-latest)'
            job['steps'] = [
                step(CHECKOUT), step(DOWNLOAD),
                step('Run cargo fmt --all --check'),
                step('Run python scripts/build_icons.py --check'),
                step("Run python -m unittest discover -s tests -p 'test_*.py' -v"),
                step('Run cargo clippy --workspace --all-targets --locked -- -D warnings'),
                step('Run cargo test --workspace --locked'),
                step('Test capture with the WinDivert driver', windows),
                step('Run dbus-run-session -- cargo test --locked --test tray_linux -- --ignored', not windows),
                step('Run dbus-run-session -- cargo test --locked --lib key_portal -- --ignored', not windows),
                step('Run cargo build --release --bins --locked'),
                step('Check both executables restrict static DLL loading to System32', windows),
                step('Collect third-party notices'),
                step('Run python scripts/check_rust.py -v', not windows),
                step('Run python scripts/check_rust.py -v', windows),
                step('Fetch the pinned WinDivert files', windows),
                step('Build the installer', windows),
                step('Install, upgrade and remove the installer', windows),
            ]
        self.runs = [self.run]
        self.total_count = None
        self.tip = BASE
        self.ancestor = BASE
        self.parents = [BASE, HEAD]
        self.checkout = {1: HEAD, 2: HEAD, 3: HEAD}
        self.refs = {}
        self.logs = {}
        self.workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/rust.yml').read_bytes()
        self.other_workflow = self.workflow

    def github(self, path):
        if path == 'pulls/7':
            return self.pr
        if path == 'git/ref/heads/' + self.pr['base']['ref']:
            return {'object': {'sha': self.tip}}
        if path == f'compare/{BASE}...{HEAD}?per_page=1':
            return {'merge_base_commit': {'sha': self.ancestor}}
        if path == f'git/commits/{MERGE}':
            return {'parents': [{'sha': sha} for sha in self.parents]}
        tested = HEAD if self.run['event'] == 'push' else MERGE
        if path == f'contents/.github/workflows/rust.yml?ref={tested}':
            return {'encoding': 'base64', 'content': base64.encodebytes(self.workflow).decode('ascii')}
        if path == f'contents/.github/workflows/rust.yml?ref={OTHER}':
            return {'encoding': 'base64', 'content': base64.encodebytes(self.other_workflow).decode('ascii')}
        if path.startswith('actions/workflows/rust.yml/runs?'):
            total = len(self.runs) if self.total_count is None else self.total_count
            return {'workflow_runs': self.runs, 'total_count': total}
        if path == 'actions/runs/42/attempts/2/jobs?per_page=100':
            return {'jobs': self.jobs}
        if path == 'actions/runs/43/attempts/2/jobs?per_page=100':
            return {'jobs': self.other_jobs}
        self.fail(f'Unexpected API request {path}')

    def job_log(self, job):
        git = r'"C:\Program Files\Git\bin\git.exe"' if job in (3, 6) else '/usr/bin/git'
        lines = [f'##[group]{CHECKOUT}', '##[endgroup]', '##[group]Getting Git version info', '##[endgroup]']
        if job in self.refs:
            lines.append(f'[command]{git} checkout --progress --force refs/remotes/pull/{self.refs[job]}/merge')
        return lines + [f'[command]{git} log -1 --format=%H', self.checkout[job],
                        f'##[group]{INSTALL if job in (1, 4) else DOWNLOAD}']

    def get(self, path):
        if path.startswith('actions/jobs/'):
            job = int(path.split('/')[2])
            newline = '\r\n' if job in (3, 6) else '\n'
            lines = self.logs.get(job, self.job_log(job))
            return ''.join(f'2026-12-25T14:50:05.0673865Z {line}{newline}' for line in lines).encode()
        return json.dumps(self.github(path)).encode()

    def check(self, expected):
        args = ['check_pr_ci.py', '7', '--base-sha', BASE, '--reviewed-sha', HEAD]
        with (patch.object(ci, 'get', self.get), patch.object(sys, 'argv', args),
              contextlib.redirect_stdout(io.StringIO()) as output):
            status = ci.main()
        report = json.loads(output.getvalue())
        self.assertEqual(status, 0 if expected else 1, report)
        self.assertIs(report['ci_verified'], expected)
        return report

    def test_internal_pr_uses_push_even_if_pr_run_was_skipped(self):
        self.runs.append(dict(self.run, event='pull_request', run_number=6, conclusion='skipped'))
        report = self.check(True)
        self.assertEqual(report['tested_sha'], HEAD)
        self.assertEqual(report['run'], 'https://github.com/Dudod1n/KPOT/actions/runs/42/attempts/2')

    def test_wrong_workflow_event_branch_or_sha_cannot_qualify(self):
        for field in ('path', 'event', 'head_branch', 'head_sha'):
            with self.subTest(field=field), patch.dict(self.run, {field: OTHER}):
                self.check(False)

    def test_tested_workflow_must_match_trusted_copy_except_for_crlf(self):
        self.workflow = self.workflow.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        self.check(True)
        self.workflow = self.workflow.replace(b'run: cargo test --workspace --locked',
                                              b'name: Run cargo test --workspace --locked\r\n        run: true')
        self.check(False)

    def test_push_cannot_build_a_different_ref_than_the_event(self):
        for job in self.checkout:
            with patch.dict(self.checkout, {job: OTHER}):
                self.check(False)

    def test_conflicting_checkouts_in_one_job_are_ambiguous(self):
        for job in self.checkout:
            lines = self.job_log(job)
            lines[-1:-1] = [lines[-3], OTHER]
            with patch.dict(self.logs, {job: lines}):
                self.check(False)

    def test_git_log_in_another_step_cannot_prove_checkout(self):
        for job in self.checkout:
            lines = self.job_log(job)
            command, sha, following = lines[-3:]
            for outside in ([command, sha] + lines[:-3] + [following],
                            lines[:-3] + [following, command, sha]):
                with self.subTest(job=job), patch.dict(self.logs, {job: outside}):
                    self.check(False)
            with patch.dict(self.logs, {job: lines + [command, OTHER]}):
                self.check(True)

    def test_missing_checkout_boundaries_cannot_prove_checkout(self):
        for job in self.checkout:
            lines = self.job_log(job)
            for incomplete in (lines[1:], lines[:-1], lines + lines):
                with self.subTest(job=job), patch.dict(self.logs, {job: incomplete}):
                    self.check(False)

    def fork(self):
        self.pr['head']['repo'] = {'full_name': 'contributor/KPOT'}
        self.run.update(event='pull_request', head_repository=self.pr['head']['repo'], pull_requests=[])
        self.checkout = dict.fromkeys(self.checkout, MERGE)
        self.refs = dict.fromkeys(self.checkout, 7)

    def test_single_pr_association_requires_the_reviewed_ref_in_every_job(self):
        self.fork()
        self.run['pull_requests'] = [{'number': 7, 'head': {'sha': HEAD}}]
        self.check(True)
        for job in self.checkout:
            lines = self.job_log(job)
            wrong = lines[-4].replace('/7/', '/8/')
            detached = lines[-4].replace('refs/remotes/pull/7/merge', MERGE)
            for commands in ([wrong], [], [lines[-4], wrong], [lines[-4], detached]):
                log = lines[:-4] + commands + lines[-3:]
                with self.subTest(job=job, commands=commands), patch.dict(self.logs, {job: log}):
                    self.check(False)

    def test_single_fork_run_without_pr_association_requires_the_reviewed_ref(self):
        self.fork()
        self.refs[1] = 8
        with self.subTest(ref='wrong'):
            self.check(False)
        del self.refs[1]
        with self.subTest(ref='missing'):
            self.check(False)

    def test_multiple_pr_associations_require_the_reviewed_ref(self):
        self.fork()
        self.run['pull_requests'] = [{'number': number, 'head': {'sha': HEAD}} for number in (7, 8)]
        self.check(True)
        stale = {'number': 7, 'head': {'sha': OTHER}}
        with patch.dict(self.run, pull_requests=self.run['pull_requests'] + [stale]):
            self.check(False)
        self.refs[1] = 8
        self.check(False)

    def test_fork_with_empty_pr_list_requires_the_exact_merge(self):
        self.fork()
        self.assertEqual(self.check(True)['tested_sha'], MERGE)
        self.checkout[2] = HEAD
        self.check(False)

    def test_selected_pr_can_be_verified_with_one_download_per_job_log(self):
        self.fork()
        downloaded = set()
        get = self.get

        def download_once(path):
            if path.endswith('/logs'):
                if path in downloaded:
                    raise OSError('Log no longer available')
                downloaded.add(path)
            return get(path)

        self.get = download_once
        self.check(True)

    def two_fork_prs(self, jobs=(1,)):
        self.fork()
        self.runs = [self.run, dict(self.run, id=43, run_number=6,
                                    run_started_at='2026-12-25T14:30:00Z', updated_at='2026-12-25T14:35:00Z')]
        self.other_jobs = []
        for job in self.jobs:
            if job['id'] in jobs:
                job_id = job['id'] + 3
                self.other_jobs.append(dict(job, id=job_id, run_id=43, steps=[s.copy() for s in job['steps']]))
                self.checkout[job_id] = OTHER
                self.refs[job_id] = 8

    def test_partial_rerun_without_relay_can_identify_another_pr_but_cannot_confirm_ours(self):
        for jobs in ((2,), (3,), (2, 3)):
            with self.subTest(jobs=jobs):
                self.two_fork_prs(jobs)
                self.assertIn('/42/attempts/2', self.check(True)['run'])
                for job in self.other_jobs:
                    self.refs[job['id']] = 7
                    self.checkout[job['id']] = MERGE
                self.assertIn('Missing or duplicate job relay', self.check(False)['error'])

    def test_single_pr_association_cannot_fall_back_to_an_older_success(self):
        self.two_fork_prs((1, 2, 3))
        self.runs[1]['pull_requests'] = [{'number': 7, 'head': {'sha': HEAD}}]
        self.checkout.update({4: MERGE, 5: MERGE, 6: MERGE})
        self.assertIn('/43/attempts/2', self.check(False)['error'])
        del self.refs[4]
        self.assertIn('/43/attempts/2', self.check(False)['error'])

    def test_associations_cannot_hide_a_newer_failed_checkout_of_our_pr(self):
        self.two_fork_prs((2,))
        self.runs[1]['conclusion'] = 'failure'
        self.other_jobs[0]['conclusion'] = 'failure'
        self.refs[5], self.checkout[5] = 7, MERGE
        other = {'number': 8, 'head': {'sha': HEAD}}
        stale = {'number': 7, 'head': {'sha': OTHER}}
        for associations in ([other], [stale], [other, stale]):
            with self.subTest(associations=associations):
                self.runs[1]['pull_requests'] = associations
                self.assertIn('/43/attempts/2', self.check(False)['error'])

    def test_newer_attempt_needs_consistent_checkout_evidence_to_exclude_it(self):
        self.two_fork_prs((2, 3))
        with patch.dict(self.refs, {6: 7}):
            self.check(False)
            with patch.dict(self.other_jobs[1], name='unknown'):
                self.check(False)
        with patch.dict(self.checkout, {6: MERGE}):
            self.check(False)
        with patch.dict(self.other_jobs[1], run_attempt=1):
            self.check(False)
        del self.refs[6]
        self.check(False)
        self.other_jobs.clear()
        self.check(False)

    def test_newer_run_for_another_fork_pr_does_not_hide_the_reviewed_merge(self):
        self.two_fork_prs()
        self.assertIn('/42/attempts/2', self.check(True)['run'])
        self.runs[1]['run_started_at'] = self.run['run_started_at']
        self.assertIn('/42/attempts/2', self.check(True)['run'])

    def test_failed_relay_tests_can_only_be_ignored_for_another_fork_pr(self):
        self.two_fork_prs()
        self.runs[1]['conclusion'] = 'failure'
        self.other_jobs[0]['conclusion'] = 'failure'
        self.other_jobs[0]['steps'][3]['conclusion'] = 'failure'
        self.other_jobs.append(dict(self.other_jobs[0], id=5, name='rust', conclusion='skipped',
                                    runner_id=0, runner_name='', steps=[]))
        self.assertIn('/42/attempts/2', self.check(True)['run'])
        with patch.dict(self.other_jobs[1], runner_id=123):
            self.check(False)
        self.refs[4] = 7
        self.assertIn('/43/attempts/2', self.check(False)['error'])
        del self.refs[4]
        self.check(False)

    def test_windows_cancelled_before_runner_assignment_has_no_checkout(self):
        self.two_fork_prs((1, 2, 3))
        self.runs[1]['conclusion'] = 'cancelled'
        windows = self.other_jobs[2]
        windows.update(conclusion='cancelled', runner_id=None, runner_name=None, steps=[])
        self.assertIn('/42/attempts/2', self.check(True)['run'])
        for change in ({'runner_id': 123}, {'runner_name': 'runner'}, {'status': 'queued'}, {'name': 'unknown'},
                       {'conclusion': 'failure'}, {'steps': [step(CHECKOUT)]}, {'run_attempt': 1}):
            with self.subTest(change=change), patch.dict(windows, change):
                self.check(False)
        self.refs.update({4: 7, 5: 7})
        self.checkout.update({4: MERGE, 5: MERGE})
        self.runs[1]['conclusion'] = 'success'
        self.assertIn('/43/attempts/2', self.check(False)['error'])

    def test_only_checkout_must_succeed_to_identify_another_pr(self):
        self.two_fork_prs()
        self.runs[1]['conclusion'] = 'failure'
        self.other_jobs[0]['conclusion'] = 'failure'
        self.other_jobs[0]['steps'][1]['conclusion'] = 'failure'
        self.assertIn('/42/attempts/2', self.check(True)['run'])
        self.other_jobs[0]['steps'][0]['conclusion'] = 'failure'
        self.check(False)

    def test_only_trusted_unambiguous_checkout_can_exclude_a_newer_run(self):
        self.two_fork_prs()
        lines = self.job_log(4)
        before, command, after = lines[:-4], lines[-4], lines[-3:]
        same_pr = command.replace('/8/', '/7/')
        for log in (lines[1:], lines[:-1], before + after + [command],
                    before + [same_pr] + after, before + [same_pr, command] + after,
                    before + [command + '/extra'] + after, before + ['unrelated ' + command] + after):
            with self.subTest(log=log), patch.dict(self.logs, {4: log}):
                self.check(False)
        self.other_workflow = b'changed'
        self.assertIn('Workflow differs', self.check(False)['error'])

    def test_newer_incomplete_or_failed_run_supersedes_success(self):
        for state in (None, 'cancelled', 'failure', 'skipped'):
            self.runs = [self.run, dict(self.run, id=43, run_number=6, conclusion=state,
                                        run_started_at='2026-12-25T14:30:00Z', updated_at='2026-12-25T14:35:00Z',
                                        status='completed' if state else 'in_progress')]
            self.check(False)

    def test_rerunning_an_older_run_supersedes_a_higher_run_number(self):
        rerun = dict(self.run, id=41, run_number=4, run_attempt=2, created_at='2026-12-25T13:00:00Z',
                     run_started_at='2026-12-25T14:30:00Z', updated_at='2026-12-25T14:35:00Z')
        for status, conclusion in (('completed', 'failure'), ('in_progress', None), ('queued', None)):
            with self.subTest(status=status):
                self.runs = [self.run, dict(rerun, status=status, conclusion=conclusion)]
                self.assertIn('/41/attempts/2', self.check(False)['error'])

    def test_ambiguous_attempt_order_cannot_confirm_success(self):
        older = dict(self.run, id=41, run_number=4, conclusion='failure')
        for change in ({}, {'run_started_at': '2026-12-25T14:01:00Z', 'updated_at': '2026-12-25T14:35:00Z'},
                       {'run_started_at': None}, {'created_at': '2026-12-25T14:40:00Z'}):
            with self.subTest(change=change):
                self.runs = [self.run, dict(older, **change)]
                self.check(False)

    def test_pending_rerun_with_an_old_start_time_cannot_confirm_success(self):
        self.runs.append(dict(self.run, id=41, run_number=4, status='queued', conclusion=None,
                              run_started_at='2026-12-25T14:01:00Z', updated_at='2026-12-25T14:15:00Z'))
        self.check(False)

    def test_incomplete_run_list_cannot_confirm_success(self):
        self.total_count = 101
        self.check(False)

    def test_each_required_job_must_succeed_in_the_same_attempt(self):
        for job in self.jobs:
            for field, value in [('head_sha', OTHER), ('run_attempt', 1), ('conclusion', 'skipped'),
                                 ('run_id', 41), ('status', 'queued'), ('name', 'other')]:
                with self.subTest(job=job['name'], field=field), patch.dict(job, {field: value}):
                    self.check(False)

    def test_each_required_step_must_succeed_exactly_once(self):
        for job in self.jobs:
            steps = job['steps']
            for i, required in enumerate(steps):
                if required['conclusion'] == 'skipped':
                    continue
                for replacement in ([], [required, required], [dict(required, conclusion='skipped')],
                                    [dict(required, status='in_progress')]):
                    changed = steps[:i] + replacement + steps[i + 1:]
                    with (self.subTest(job=job['name'], step=required['name'], replacement=replacement),
                          patch.dict(job, steps=changed)):
                        self.check(False)

    def test_ssh_check_must_run_on_the_correct_platform(self):
        for job in self.jobs[1:]:
            linux, windows = [s for s in job['steps'] if s['name'] == 'Run python scripts/check_rust.py -v']
            linux['conclusion'], windows['conclusion'] = windows['conclusion'], linux['conclusion']
            with self.subTest(job=job['name']):
                self.check(False)
            linux['conclusion'], windows['conclusion'] = windows['conclusion'], linux['conclusion']

    def test_stale_review_and_conflicts(self):
        for change in ({'mergeable': False}, {'mergeable': None}, {'draft': True}, {'state': 'closed'},
                       {'head': dict(self.pr['head'], sha=OTHER)}):
            with patch.dict(self.pr, change):
                self.check(False)
        self.ancestor = OTHER
        self.check(False)

    def test_checks_live_base_again_after_reading_ci(self):
        github = self.github

        def move_base(path):
            if '/jobs?' in path:
                self.tip = OTHER
            return github(path)

        self.github = move_base
        self.assertIn('moved', self.check(False)['error'])

    def test_new_attempt_while_checking_logs_invalidates_result(self):
        github = self.github

        def rerun(path):
            if '/jobs?' in path:
                self.runs = [dict(self.run, run_attempt=3)]
            return github(path)

        self.github = rerun
        self.assertIn('CI changed', self.check(False)['error'])

    def test_change_in_fork_run_list_during_checkout_invalidates_result(self):
        self.two_fork_prs()
        get = self.get

        def remove_run(path):
            if path == 'actions/jobs/3/logs':
                self.runs = [self.run]
            return get(path)

        self.get = remove_run
        self.assertIn('CI changed', self.check(False)['error'])

    def test_missing_checkout_evidence_does_not_expose_the_log(self):
        self.checkout[3] = 'unexpected-output'
        report = self.check(False)
        self.assertIn('Cannot confirm checkout', report['error'])
        self.assertNotIn('unexpected-output', report['error'])

    def test_release_checks_parents_and_actual_checkout_on_both_platforms(self):
        self.pr['base']['ref'] = 'main'
        self.pr['head']['ref'] = 'dev'
        self.checkout = dict.fromkeys(self.checkout, MERGE)
        self.refs = dict.fromkeys(self.checkout, 7)
        self.run.update(event='pull_request', head_branch='dev',
                        pull_requests=[{'number': 7, 'head': {'sha': HEAD}}])
        self.assertEqual(self.check(True)['tested_sha'], MERGE)
        for job in self.checkout:
            with patch.dict(self.checkout, {job: OTHER}):
                self.check(False)
        self.parents[0] = OTHER
        self.check(False)
