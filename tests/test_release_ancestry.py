"""Run the release workflow's commit check on a disposable Git history."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/rust-release.yml'


@unittest.skipUnless(sys.platform == 'linux', 'The release job runs on Ubuntu')
class ReleaseAncestryTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = dict(PATH=os.environ['PATH'], GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        self.git('init', '-b', 'main')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('commit', '--allow-empty', '-m', 'base')
        self.git('commit', '--allow-empty', '-m', 'main')
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.repo, env=self.env,
                                       text=True, stderr=subprocess.PIPE).strip()

    def check_release(self, event_sha):
        workflow = WORKFLOW.read_text(encoding='utf-8')
        before_package, package, _ = workflow.partition('      - name: Package binaries')
        self.assertTrue(package)
        _, check, rest = before_package.partition('      - name: Verify release commit\n        run: |\n')
        self.assertTrue(check, 'Missing release commit check before packaging')
        script = textwrap.dedent(rest.split('\n      - ', 1)[0])
        return subprocess.run(['bash', '-e', '-c', script],
                              cwd=self.repo, env=dict(self.env, GITHUB_SHA=event_sha),
                              capture_output=True, text=True)

    def test_lightweight_tag_at_main_tip_is_allowed(self):
        self.git('tag', 'v2')
        result = self.check_release(self.git('rev-parse', 'v2'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_annotated_tag_on_ancestor_is_allowed(self):
        self.git('tag', '-a', 'v1', '-m', 'release', 'HEAD^')
        self.git('switch', '--detach', 'v1')
        for ref in ('v1', 'v1^{commit}'):
            with self.subTest(ref=ref):
                result = self.check_release(self.git('rev-parse', ref))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_tag_on_diverged_branch_is_rejected(self):
        self.git('switch', '-c', 'topic', 'HEAD^')
        self.git('commit', '--allow-empty', '-m', 'topic')
        self.git('tag', 'v1')
        result = self.check_release(self.git('rev-parse', 'v1'))
        self.assertNotEqual(result.returncode, 0)

    def test_checkout_must_match_event_even_if_both_commits_are_on_main(self):
        result = self.check_release(self.git('rev-parse', 'HEAD^'))
        self.assertNotEqual(result.returncode, 0)

    def test_incomplete_history_is_rejected_even_at_main_tip(self):
        tip = self.git('rev-parse', 'HEAD')
        (self.repo / '.git/shallow').write_text(tip + '\n', encoding='ascii')
        result = self.check_release(tip)
        self.assertNotEqual(result.returncode, 0)

    def test_tag_named_origin_main_cannot_replace_the_missing_remote_branch(self):
        self.git('update-ref', '-d', 'refs/remotes/origin/main')
        self.git('tag', 'origin/main')
        result = self.check_release(self.git('rev-parse', 'HEAD'))
        self.assertNotEqual(result.returncode, 0)
