"""Check Rust desktop CI for a reviewed KPOT PR using GitHub metadata and checkout logs."""
import argparse
import base64
from datetime import datetime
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


def checkout_labels(job, *, require_following_success):
    job_id = job['id']
    # Checkout and its successor are the first two Run groups in the trusted workflow.
    following = 'Run rustup toolchain install' if job['name'] == 'relay' else 'Run actions/download-artifact@'
    labels = []
    for prefix, require_success in (('Run actions/checkout@', True), (following, require_following_success)):
        steps = [step for step in job['steps'] if step['name'].startswith(prefix)]
        if (len(steps) != 1 or steps[0]['status'] != 'completed'
                or (require_success and steps[0]['conclusion'] != 'success')):
            raise ValueError(f'Cannot confirm {prefix} for job {job_id}')
        labels.append(steps[0]['name'].encode())
    return labels


def checkout_evidence(job, labels):
    job_id = job['id']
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
    return commits.pop().decode('ascii'), checkout


def checkout_number(job, checkout, url):
    git = rb'"C:\Program Files\Git\bin\git.exe"' if job['name'] == 'rust (windows-latest)' else b'/usr/bin/git'
    commands = re.findall(rb'^\S+ \[command\]' + re.escape(git) + rb' checkout ([^\r\n]*)\r?$', checkout, re.M)
    pr = re.fullmatch(rb'--progress --force refs/remotes/pull/([1-9][0-9]*)/merge',
                      commands[0] if len(commands) == 1 else b'')
    refs = set(re.findall(rb"(?:^|[\s:'])refs/remotes/pull/([^\s']+)", checkout))
    if not pr or refs != {pr[1] + b'/merge'}:
        raise ValueError(f'Cannot confirm PR checkout: {url}')
    return int(pr[1])


def checkout_pr(run, jobs):
    # A partial rerun may omit relay. All available checkouts must agree.
    url = run_url(run)
    evidence = set()
    for job in jobs:
        completed_job(jobs, run, job['name'])
        # A skipped matrix can appear as a single "rust" job without a platform.
        if ((job['name'] in JOBS or job['name'] == 'rust') and job['conclusion'] in ('cancelled', 'skipped')
                and job['steps'] == [] and job['runner_id'] in (None, 0) and not job.get('runner_name')):
            continue
        if job['name'] not in JOBS:
            raise ValueError(f'Unexpected CI job: {url}')
        labels = checkout_labels(job, require_following_success=False)
        sha, checkout = checkout_evidence(job, labels)
        evidence.add((checkout_number(job, checkout, url), sha))
    if len(evidence) != 1:
        raise ValueError(f'Cannot confirm PR checkout: {url}')
    number, sha = evidence.pop()
    check_workflow(sha, url)
    # GitHub can omit associations. A nonempty list must corroborate the actual checkout.
    heads = {pr['head']['sha'] for pr in run['pull_requests'] if pr['number'] == number}
    if run['pull_requests'] and heads != {run['head_sha']}:
        raise ValueError(f'PR associations contradict checkout: {url}')
    return number, sha


def attempt_times(run):
    # A rerun keeps the original run_number and created_at.
    created, started, updated = (datetime.strptime(run[key], '%Y-%m-%dT%H:%M:%SZ')
                                 for key in ('created_at', 'run_started_at', 'updated_at'))
    if not created <= started <= updated or run['run_attempt'] < 1:
        raise ValueError('Invalid CI attempt metadata')
    return started, updated


def matching_runs(head_sha, source, branch, event):
    query = urlencode({'event': event, 'head_sha': head_sha, 'branch': branch, 'per_page': 100})
    page = api(f'actions/workflows/rust.yml/runs?{query}')
    runs = page['workflow_runs']
    if page['total_count'] != len(runs):
        raise ValueError('Incomplete CI run list')
    matching = [run for run in runs
                if run['path'] == WORKFLOW and run['event'] == event
                and run['head_sha'] == head_sha and run['head_branch'] == branch
                and run['head_repository']['full_name'] == source]
    return sorted(matching, key=lambda run: run['id'])


def latest_run(matching, number, event, merge_sha):
    attempts = [(attempt_times(run), run) for run in matching]
    attempts.sort(key=lambda item: item[0], reverse=True)
    latest = None
    for (started, updated), run in attempts:
        # A queued rerun may still carry an earlier start time.
        if latest and run['status'] == 'completed' and started < latest_start and updated < latest_update:
            continue
        jobs = None
        if event == 'pull_request':
            jobs = run_jobs(run)
            checked_pr, sha = checkout_pr(run, jobs)
            if checked_pr != number:
                continue
            if sha != merge_sha:
                raise ValueError(f'Wrong test merge checkout: {run_url(run)}')
        if latest:
            raise ValueError('Ambiguous CI attempt order')
        latest, latest_start, latest_update = (run, jobs), started, updated
    if not latest:
        raise ValueError(f'No matching Rust desktop {event} run')
    return latest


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


def check_workflow(expected, url):
    # A modified workflow can retain the same job and step names but run different commands.
    workflow = api(f'contents/{WORKFLOW}?ref={expected}')
    trusted = (Path(__file__).resolve().parents[1] / WORKFLOW).read_bytes()
    if (workflow['encoding'] != 'base64' or
            base64.b64decode(workflow['content']).replace(b'\r\n', b'\n') != trusted.replace(b'\r\n', b'\n')):
        raise ValueError(f'Workflow differs from trusted copy: {url}')


def run_url(run):
    return f"https://github.com/{REPO}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"


def run_jobs(run):
    return api(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")['jobs']


def completed_job(jobs, run, name):
    found = [job for job in jobs if job['name'] == name]
    if len(found) != 1:
        raise ValueError(f'Missing or duplicate job {name}: {run_url(run)}')
    job = found[0]
    if (job['head_sha'] != run['head_sha'] or job['run_id'] != run['id']
            or job['run_attempt'] != run['run_attempt'] or job['status'] != 'completed'):
        raise ValueError(f'Unconfirmed job {name}: {run_url(run)}')
    return job


def check_run(run, jobs, expected):
    url = run_url(run)
    if run['status'] != 'completed' or run['conclusion'] != 'success':
        raise ValueError(f"Run {run['conclusion'] or run['status']}: {url}")
    if run['event'] == 'push':
        check_workflow(expected, url)
        jobs = run_jobs(run)
    results = {}
    for name in JOBS:
        job = completed_job(jobs, run, name)
        if job['conclusion'] != 'success':
            raise ValueError(f'Unconfirmed job {name}: {url}')
        check_steps(job, url)
        # PR checkouts were already verified while selecting this attempt.
        labels = checkout_labels(job, require_following_success=True)
        if run['event'] == 'push' and checkout_evidence(job, labels)[0] != expected:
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
    runs = matching_runs(head_sha, source, branch, event)
    run, jobs = latest_run(runs, number, event, merge_sha)
    result = check_run(run, jobs, merge_sha or head_sha)
    # Recheck all candidates, including attempts excluded by their checkout logs.
    if matching_runs(head_sha, source, branch, event) != runs:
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
