"""Exercise the CLI against recorded shapes of GitHub responses, without network access."""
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


class CheckPrTests(unittest.TestCase):
    def setUp(self):
        self.pr = {
            'state': 'open', 'draft': False, 'mergeable': True, 'merge_commit_sha': MERGE,
            'head': {'ref': 'test/example', 'sha': HEAD, 'repo': {'full_name': 'Dudod1n/KPOT'}},
            'base': {'ref': 'dev', 'sha': BASE},
        }
        self.run = {
            'id': 42, 'run_number': 5, 'run_attempt': 2, 'path': '.github/workflows/rust.yml',
            'head_sha': HEAD, 'head_branch': 'test/example', 'event': 'push',
            'head_repository': {'full_name': 'Dudod1n/KPOT'},
            'status': 'completed', 'conclusion': 'success',
        }
        self.jobs = [
            {'id': i, 'name': name, 'status': 'completed', 'conclusion': 'success',
             'head_sha': HEAD, 'run_id': 42, 'run_attempt': 2}
            for i, name in enumerate(('relay', 'rust (ubuntu-22.04)', 'rust (windows-latest)'), 1)]
        for job in self.jobs[1:]:
            job['steps'] = [
                {'name': 'Run cargo test --workspace --locked',
                 'status': 'completed', 'conclusion': 'success'},
                {'name': 'Platform-specific check', 'status': 'completed', 'conclusion': 'skipped'},
            ]
        self.runs = [self.run]
        self.tip = BASE
        self.ancestor = BASE
        self.parents = [BASE, HEAD]
        self.checkout = {1: HEAD, 2: HEAD, 3: HEAD}

    def github(self, path):
        if path == 'pulls/7':
            return self.pr
        if path == 'git/ref/heads/' + self.pr['base']['ref']:
            return {'object': {'sha': self.tip}}
        if path == f'compare/{BASE}...{HEAD}?per_page=1':
            return {'merge_base_commit': {'sha': self.ancestor}}
        if path == f'git/commits/{MERGE}':
            return {'parents': [{'sha': sha} for sha in self.parents]}
        if path.startswith('actions/workflows/rust.yml/runs?'):
            return {'workflow_runs': self.runs}
        if path == 'actions/runs/42/attempts/2/jobs?per_page=100':
            return {'jobs': self.jobs}
        self.fail(f'Unexpected API request {path}')

    def get(self, path):
        if path.startswith('actions/jobs/'):
            job = int(path.split('/')[2])
            command = 'git.exe"' if job == 3 else 'git'
            newline = '\r\n' if job == 3 else '\n'
            return (f'time {command} log -1 --format=%H{newline}'
                    f'2026-12-19T10:52:46Z {self.checkout[job]}{newline}').encode()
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

    def test_push_cannot_build_a_different_ref_than_the_event(self):
        for job in self.checkout:
            with patch.dict(self.checkout, {job: OTHER}):
                self.check(False)

    def test_conflicting_checkouts_in_one_job_are_ambiguous(self):
        for job in self.checkout:
            with patch.dict(self.checkout, {job: HEAD + '\ntime git log -1 --format=%H\ntime ' + OTHER}):
                self.check(False)

    def test_fork_with_empty_pr_list_requires_the_exact_merge(self):
        self.pr['head']['repo'] = {'full_name': 'contributor/KPOT'}
        self.run.update(event='pull_request', head_repository=self.pr['head']['repo'], pull_requests=[])
        self.checkout = dict.fromkeys(self.checkout, MERGE)
        self.assertEqual(self.check(True)['tested_sha'], MERGE)
        self.checkout[2] = HEAD
        self.check(False)

    def test_newer_incomplete_or_failed_run_supersedes_success(self):
        for state in (None, 'cancelled', 'failure', 'skipped'):
            self.runs = [self.run, dict(self.run, run_number=6, conclusion=state,
                                        status='completed' if state else 'in_progress')]
            self.check(False)

    def test_each_required_job_must_succeed_in_the_same_attempt(self):
        for job in self.jobs:
            for field, value in [('head_sha', OTHER), ('run_attempt', 1), ('conclusion', 'skipped'),
                                 ('run_id', 41), ('status', 'queued'), ('name', 'other')]:
                with self.subTest(job=job['name'], field=field), patch.dict(job, {field: value}):
                    self.check(False)

    def test_each_rust_job_requires_one_successful_workspace_test_step(self):
        for job in self.jobs[1:]:
            step = job['steps'][0]
            for steps in ([], [dict(step, conclusion='skipped')], [step, step],
                          [dict(step, status='in_progress')], [dict(step, name=step['name'] + ' -v')]):
                with self.subTest(job=job['name'], steps=steps), patch.dict(job, steps=steps):
                    self.check(False)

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

    def test_missing_checkout_evidence_does_not_expose_the_log(self):
        self.checkout[3] = 'unexpected-output'
        report = self.check(False)
        self.assertIn('Cannot confirm checkout', report['error'])
        self.assertNotIn('unexpected-output', report['error'])

    def test_release_checks_parents_and_actual_checkout_on_both_platforms(self):
        self.pr['base']['ref'] = 'main'
        self.pr['head']['ref'] = 'dev'
        self.checkout = dict.fromkeys(self.checkout, MERGE)
        self.run.update(event='pull_request', head_branch='dev',
                        pull_requests=[{'number': 7, 'head': {'sha': HEAD}}])
        self.assertEqual(self.check(True)['tested_sha'], MERGE)
        for job in self.checkout:
            with patch.dict(self.checkout, {job: OTHER}):
                self.check(False)
        self.parents[0] = OTHER
        self.check(False)
