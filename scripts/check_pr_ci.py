"""Check Rust desktop CI for a reviewed KPOT PR using GitHub metadata and checkout logs."""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode


REPO = 'Dudod1n/KPOT'
WORKFLOW = '.github/workflows/rust.yml'
RUST_STEPS = (
    'Run cargo fmt --all --check',
    'Run python scripts/build_icons.py --check',
    "Run python -m unittest discover -s tests -p 'test_*.py' -v",
    'Run cargo clippy --workspace --all-targets --locked -- -D warnings',
    'Run cargo test --workspace --locked',
    'Run cargo build --release --bins --locked',
    'Collect third-party notices',
)
JOBS = {
    'relay': (
        'Check the aarch64 emulator',
        'Run cargo test --locked -p krot-udp-proto -p krot-relay --target x86_64-unknown-linux-musl',
        'Run cargo test --locked -p krot-udp-proto -p krot-relay --target aarch64-unknown-linux-musl',
        'Build the relay for both architectures',
    ),
    'rust (ubuntu-22.04)': RUST_STEPS + (
        'Run dbus-run-session -- cargo test --locked --test tray_linux -- --ignored',
        'Run dbus-run-session -- cargo test --locked --lib key_portal -- --ignored',
    ),
    'rust (windows-latest)': RUST_STEPS + (
        'Test capture with the WinDivert driver',
        'Check both executables restrict static DLL loading to System32',
        'Fetch the pinned WinDivert files',
        'Build the installer',
        'Install, upgrade and remove the installer',
    ),
}


def get(path):
    return subprocess.run(
        ['gh', 'api', '--method', 'GET', f'repos/{REPO}/{path}'],
        capture_output=True, timeout=30, check=True).stdout


def api(path):
    return json.loads(get(path))


def full_sha(value):
    if not re.fullmatch('[0-9a-fA-F]{40}', value):
        raise argparse.ArgumentTypeError('expected a full commit SHA')
    return value.lower()


def snapshot(number, base_sha, head_sha):
    pr = api(f'pulls/{number}')
    target = pr['base']['ref']
    if pr['state'] != 'open' or pr['draft'] or pr['mergeable'] is not True:
        raise ValueError('PR is closed, a draft, conflicting or mergeability is unknown')
    if target not in ('dev', 'main') or pr['head']['sha'] != head_sha:
        raise ValueError('Unexpected target branch or reviewed HEAD has changed')
    # The PR payload may still refer to the base at the last synchronization.
    if api(f'git/ref/heads/{target}')['object']['sha'] != base_sha:
        raise ValueError(f'{target} has moved since review')
    source = pr['head']['repo']['full_name']
    branch = pr['head']['ref']
    if target == 'main' and (source != REPO or branch != 'dev'):
        raise ValueError('Only dev can be released into main')
    if source == REPO and target == 'dev':
        return source, branch, 'push', None
    if not pr['merge_commit_sha']:
        raise ValueError('Missing test merge commit')
    return source, branch, 'pull_request', pr['merge_commit_sha']


def checkout_sha(job):
    job_id = job['id']
    # Checkout and its successor are the first two Run groups in the trusted workflow.
    following = 'Run rustup toolchain install' if job['name'] == 'relay' else 'Run actions/download-artifact@'
    labels = []
    for prefix in ('Run actions/checkout@', following):
        steps = [step for step in job['steps'] if step['name'].startswith(prefix)]
        if len(steps) != 1 or steps[0]['status'] != 'completed' or steps[0]['conclusion'] != 'success':
            raise ValueError(f'Cannot confirm {prefix} for job {job_id}')
        labels.append(steps[0]['name'].encode())
    log = get(f'actions/jobs/{job_id}/logs')
    groups = list(re.finditer(rb'^\S+ ##\[group\](Run [^\r\n]+)\r?$', log, re.M))
    if ([group[1] for group in groups[:2]] != labels
            or sum(group[1].startswith(b'Run actions/checkout@') for group in groups) != 1):
        raise ValueError(f'Cannot confirm checkout boundaries for job {job_id}')
    # actions/checkout prints the commit directly after this command on Linux and Windows.
    checkout = log[groups[0].end():groups[1].start()]
    commits = set(re.findall(rb'^\S+ \[command\][^\r\n]*git(?:\.exe")? log -1 --format=%H\r?\n'
                             rb'\S+ ([a-f0-9]{40})\r?$', checkout, re.M))
    if len(commits) != 1:
        raise ValueError(f'Cannot confirm checkout for job {job_id}')
    return commits.pop().decode('ascii')


def latest_run(number, head_sha, source, branch, event):
    query = urlencode({'event': event, 'head_sha': head_sha, 'branch': branch})
    runs = api(f'actions/workflows/rust.yml/runs?{query}')['workflow_runs']
    matching = [run for run in runs
                if run['path'] == WORKFLOW and run['event'] == event
                and run['head_sha'] == head_sha and run['head_branch'] == branch
                and run['head_repository']['full_name'] == source]
    if event == 'pull_request':
        # GitHub can omit PR associations, especially for forks. The exact test merge
        # and both its parents must still match, independently of this list.
        matching = [run for run in matching if not run['pull_requests'] or any(
            pr['number'] == number and pr['head']['sha'] == head_sha
            for pr in run['pull_requests'])]
    if not matching:
        raise ValueError(f'No matching Rust desktop {event} run')
    return max(matching, key=lambda item: item['run_number'])


def check_steps(job, url):
    name = job['name']
    required = dict.fromkeys(JOBS[name], ['success'])
    if name != 'relay':
        # Both SSH steps have the same display name, Linux first and Windows second.
        required['Run python scripts/check_rust.py -v'] = (
            ['success', 'skipped'] if name == 'rust (ubuntu-22.04)' else ['skipped', 'success'])
    for label, expected in required.items():
        steps = [step for step in job['steps'] if step['name'] == label]
        if (any(step['status'] != 'completed' for step in steps)
                or [step['conclusion'] for step in steps] != expected):
            raise ValueError(f'Unconfirmed step {label} in {name}: {url}')


def check_run(run, head_sha, merge_sha):
    expected = merge_sha or head_sha
    run_id, attempt = run['id'], run['run_attempt']
    url = f'https://github.com/{REPO}/actions/runs/{run_id}/attempts/{attempt}'
    if run['status'] != 'completed' or run['conclusion'] != 'success':
        raise ValueError(f"Run {run['conclusion'] or run['status']}: {url}")
    # A modified workflow can retain the same job and step names but run different commands.
    workflow = api(f'contents/{WORKFLOW}?ref={expected}')
    trusted = (Path(__file__).resolve().parents[1] / WORKFLOW).read_bytes()
    if (workflow['encoding'] != 'base64' or
            base64.b64decode(workflow['content']).replace(b'\r\n', b'\n') != trusted.replace(b'\r\n', b'\n')):
        raise ValueError(f'Workflow differs from trusted copy: {url}')
    jobs = api(f'actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100')['jobs']
    results = {}
    for name in JOBS:
        found = [job for job in jobs if job['name'] == name]
        if len(found) != 1:
            raise ValueError(f'Missing or duplicate job {name}: {url}')
        job = found[0]
        if (job['head_sha'] != head_sha or job['run_id'] != run_id or job['run_attempt'] != attempt
                or job['status'] != 'completed' or job['conclusion'] != 'success'):
            raise ValueError(f'Unconfirmed job {name}: {url}')
        check_steps(job, url)
        # The event SHA doesn't prove which ref actions/checkout actually built.
        if checkout_sha(job) != expected:
            raise ValueError(f'Wrong checkout in {name}: {url}')
        results[name] = job['conclusion']
    return {'event': run['event'], 'run': url, 'jobs': results, 'tested_sha': expected}


def verify(number, base_sha, head_sha):
    before = snapshot(number, base_sha, head_sha)
    source, branch, event, merge_sha = before
    if event == 'push':
        # A push tests HEAD alone. It must include the reviewed tip of dev.
        comparison = api(f'compare/{base_sha}...{head_sha}?per_page=1')
        if comparison['merge_base_commit']['sha'] != base_sha:
            raise ValueError('HEAD does not include the reviewed dev commit')
    else:
        merge = api(f'git/commits/{merge_sha}')
        if [parent['sha'] for parent in merge['parents']] != [base_sha, head_sha]:
            raise ValueError('Test merge does not match the reviewed base and HEAD')
    run = latest_run(number, head_sha, source, branch, event)
    result = check_run(run, head_sha, merge_sha)
    latest = latest_run(number, head_sha, source, branch, event)
    if (run['id'], run['run_attempt']) != (latest['id'], latest['run_attempt']):
        raise ValueError('CI changed during verification')
    if snapshot(number, base_sha, head_sha) != before:
        raise ValueError('PR changed during verification')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pr', type=int)
    parser.add_argument('--base-sha', type=full_sha, required=True)
    parser.add_argument('--reviewed-sha', type=full_sha, required=True)
    args = parser.parse_args()
    report = vars(args)
    try:
        report.update(verify(args.pr, args.base_sha, args.reviewed_sha))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as error:
        report['error'] = str(error)
    report['ci_verified'] = 'error' not in report
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report['ci_verified'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
