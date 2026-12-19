"""Install, use, upgrade and remove the КРОТ package on this Windows computer, checking each step.

For CI on a disposable runner with administrator rights: it changes the system. It checks
that the service runs from Program Files as LocalSystem, that nobody but administrators can
change the installed files, that the installed КРОТ gets its interception helper from the
service, that an upgrade keeps the service working and that removal leaves nothing behind.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


PROGRAM_FILES = Path(os.environ.get('ProgramW6432', r'C:\Program Files'))
PROGRAM_DATA = Path(os.environ.get('ProgramData', r'C:\ProgramData'))
INSTALL = PROGRAM_FILES / 'KROT'
DATA = PROGRAM_DATA / 'KROT'
SHORTCUT = PROGRAM_DATA / r'Microsoft\Windows\Start Menu\Programs\КРОТ.lnk'
SERVICE = 'KrotDivert'
FILES = ['krot.exe', 'krot-cli.exe', 'WinDivert.dll', 'WinDivert64.sys',
         'LICENSE.txt', 'THIRD_PARTY_NOTICES.txt', 'WinDivert-LICENSE.txt']
SYSTEM, ADMINISTRATORS = 'S-1-5-18', 'S-1-5-32-544'
TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
# FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
# DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
WRITE_RIGHTS = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
INHERIT_ONLY = 2
COMMAND_TIMEOUT = 30
MSI_TIMEOUT = 180
EXIT_TIMEOUT = 10
HELPER_PROCESSES = (
    'Get-CimInstance Win32_Process -Filter "Name=\'krot.exe\'" | '
    'Where-Object { $_.CommandLine -like "*divert-service*" }')


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def step(text):
    print(f'== {text}', flush=True)


def run_captured(command, *, check=False, env=None):
    # Avoid waiting for EOF on a pipe that a Windows descendant may still hold after
    # subprocess kills the timed-out process.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                env=env, timeout=COMMAND_TIMEOUT)
        stdout.seek(0)
        stderr.seek(0)
        result.stdout, result.stderr = stdout.read(), stderr.read()
    if check:
        result.check_returncode()
    return result


def powershell(script, **variables):
    environment = dict(os.environ, **{f'KROT_{key.upper()}': str(value) for key, value in variables.items()})
    prologue = '[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = "Stop"; '
    result = run_captured(['powershell', '-NoProfile', '-NonInteractive', '-Command', prologue + script],
                          env=environment)
    output = result.stdout.decode('utf-8', 'replace').strip()
    if result.returncode != 0:
        raise AssertionError(f'PowerShell failed: {result.stderr.decode("utf-8", "replace")}\n{output}')
    return json.loads(output) if output else None


def as_list(value):
    return [] if value is None else value if isinstance(value, list) else [value]


def print_msi_log(log):
    try:
        tail = log.read_text(encoding='utf-16', errors='replace')[-20_000:]
    except OSError as error:
        print(f'Cannot read MSI log {log}: {error}', flush=True)
    else:
        print(tail, flush=True)


def msiexec(log, *arguments, install_folder=None):
    step(f'msiexec {arguments[0]} ({log.name})')
    command = ['msiexec', *arguments, '/qn', '/norestart', '/l*v!', str(log)]
    if install_folder is not None:
        # MSI expects INSTALLFOLDER="path with spaces", with the quotes around the value.
        value = subprocess.list2cmdline([str(install_folder)])
        command = f'{subprocess.list2cmdline(command)} INSTALLFOLDER={value}'
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, timeout=MSI_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        print_msi_log(log)
        raise AssertionError(f'msiexec did not finish within {MSI_TIMEOUT} seconds ({log.name})') from error
    if result.returncode != 0:
        print_msi_log(log)
        raise AssertionError(f'msiexec {" ".join(arguments)} exited with {result.returncode}')


def wizard(package, expected, log):
    """Drive the full Russian MSI UI on a disposable Windows runner, without changing focus."""
    try:
        process = subprocess.Popen(['msiexec', '/i', str(package), '/norestart', '/l*v!', str(log)])
        drive_wizard(process, expected)
    except Exception:
        print_msi_log(log)
        raise


def drive_wizard(process, expected, *, from_app=False):
    import ctypes as c
    from ctypes import wintypes as w

    user = c.WinDLL('user32', use_last_error=True)
    callback = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    user.EnumWindows.argtypes = [callback, w.LPARAM]
    user.EnumChildWindows.argtypes = [w.HWND, callback, w.LPARAM]
    user.GetWindowThreadProcessId.argtypes = [w.HWND, c.POINTER(w.DWORD)]
    user.SendMessageTimeoutW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPWSTR, w.UINT, w.UINT,
                                         c.POINTER(c.c_size_t)]
    user.IsWindowVisible.argtypes = [w.HWND]
    user.IsWindowEnabled.argtypes = [w.HWND]
    user.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]

    step(f'check the wizard result: {expected}')
    controls = {}
    installer_pid = process.pid

    @callback
    def child(hwnd, _):
        if user.IsWindowVisible(hwnd):
            # WM_GETTEXT reads controls owned by msiexec. Bound each call if its UI is busy.
            text = c.create_unicode_buffer(512)
            length = c.c_size_t()
            if user.SendMessageTimeoutW(hwnd, 0x000D, len(text), text, 2, 500, c.byref(length)) and length.value:
                controls[text.value.replace('&', '').strip()] = hwnd
        return True

    @callback
    def window(hwnd, _):
        pid = w.DWORD()
        user.GetWindowThreadProcessId(hwnd, c.byref(pid))
        if pid.value == installer_pid and user.IsWindowVisible(hwnd):
            user.EnumChildWindows(hwnd, child, 0)
        return True

    try:
        deadline = time.monotonic() + MSI_TIMEOUT
        if from_app:
            # Only interact with the msiexec child of this test's installer.exe.
            query = (f'Get-CimInstance Win32_Process -Filter "ParentProcessId={process.pid} '
                     "AND Name='msiexec.exe'\" | Select-Object -ExpandProperty ProcessId | ConvertTo-Json")
            installer_pid = powershell(query)
            while not installer_pid:
                assert process.poll() is None, f'helper exited early: {process.returncode}'
                assert time.monotonic() < deadline, 'the helper did not launch msiexec'
                time.sleep(0.5)
                installer_pid = powershell(query)
        for button in (['Готово'] if from_app else ['Далее', 'Установить', 'Готово']):
            while True:
                assert process.poll() is None, f'wizard exited before {button}: {process.returncode}'
                controls.clear()
                user.EnumWindows(window, 0)
                if from_app:
                    # WiX also shows a disabled Next button while preparing and installing.
                    for label in ('Далее', 'Установить'):
                        if label in controls and user.IsWindowEnabled(controls[label]):
                            raise AssertionError(f'unexpected second confirmation: {label}')
                handle = controls.get(button)
                if handle and user.IsWindowEnabled(handle):
                    if button == 'Готово':
                        assert any(expected in label for label in controls), list(controls)
                    if not user.PostMessageW(handle, 0x00F5, 0, 0):  # BM_CLICK
                        raise c.WinError(c.get_last_error())
                    break
                assert time.monotonic() < deadline, f'waiting for {button}: {list(controls)}'
                time.sleep(0.25)
        assert process.wait(timeout=COMMAND_TIMEOUT) == 0, process.returncode
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=EXIT_TIMEOUT)


def check_install_sequence(package):
    step(f'check action sequence in {package.name}')
    rows = powershell(
        '$installer = New-Object -ComObject WindowsInstaller.Installer; '
        '$db = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", '
        '$null, $installer, @($env:KROT_PACKAGE, 0)); '
        '$view = $db.OpenView("SELECT * FROM InstallExecuteSequence"); '
        '$view.Execute(); '
        '$actions = @(while ($record = $view.Fetch()) { '
        '[pscustomobject]@{ action = $record.GetType().InvokeMember("StringData", "GetProperty", '
        '$null, $record, @(1)); condition = $record.GetType().InvokeMember("StringData", '
        '"GetProperty", $null, $record, @(2)); sequence = $record.GetType().InvokeMember("IntegerData", '
        '"GetProperty", $null, $record, @(3)) } }); '
        'ConvertTo-Json -InputObject $actions -Compress', package=package)
    by_action = {row['action']: row for row in rows}
    actions = ['InstallInitialize', 'StopInstalledFolder', 'InstallExecute', 'RemoveExistingProducts',
               'RemoveFiles', 'InstallFiles']
    ordered = [by_action[action]['sequence'] for action in actions]
    assert all(0 < first < second for first, second in zip(ordered, ordered[1:])), dict(zip(actions, ordered))
    for action in ('StopInstalledFolder', 'InstallExecute'):
        condition = by_action[action]['condition']
        assert condition == 'NOT REMOVE="ALL"', f'{package}: unexpected condition for {action}: {condition}'


def check_no_reboot(log, directory=INSTALL):
    import winreg

    text = log.read_text(encoding='utf-16', errors='replace')
    assert 'ReplacedInUseFiles = 1' not in text, 'a file waits for a reboot'

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\Session Manager') as key:
        try:
            pending, _ = winreg.QueryValueEx(key, 'PendingFileRenameOperations')
        except FileNotFoundError:
            return
    prefix = str(directory).casefold()
    remaining = [path for path in pending if prefix + '\\' in path.casefold()
                 or path.casefold().endswith(prefix)]
    assert not remaining, f'files in {directory} wait for a reboot: {remaining}'


def acl(path):
    return powershell(
        '$acl = Get-Acl -LiteralPath $env:KROT_PATH; '
        '[pscustomobject]@{ owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; '
        'protected = $acl.AreAccessRulesProtected; '
        'rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { '
        '[pscustomobject]@{ sid = $_.IdentityReference.Value; rights = [long]$_.FileSystemRights.value__; '
        'allow = ($_.AccessControlType -eq "Allow"); propagation = [int]$_.PropagationFlags } }) } '
        '| ConvertTo-Json -Depth 4 -Compress', path=path)


def check_admin_only(path, owners=(SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER)):
    """Only SYSTEM, administrators and TrustedInstaller may change `path` or own it."""
    info = acl(path)
    assert info['owner'] in owners, f'{path}: owner {info["owner"]}'
    for rule in as_list(info['rules']):
        if not rule['allow'] or rule['propagation'] & INHERIT_ONLY:
            continue
        if rule['sid'] not in (SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER):
            assert not rule['rights'] & 0xFFFFFFFF & WRITE_RIGHTS, f'{path}: {rule["sid"]} may write'
    return info


def service():
    return powershell(
        f'Get-CimInstance Win32_Service -Filter "Name=\'{SERVICE}\'" | '
        'Select-Object State, StartMode, StartName, PathName | ConvertTo-Json -Compress')


def uninstall_entries():
    return as_list(powershell(
        'Get-ChildItem HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall | '
        'ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.DisplayName -eq "КРОТ" } | '
        'Select-Object DisplayName, DisplayVersion | ConvertTo-Json -Compress'))


def helper_owners():
    """Owners of the running helpers that the service started."""
    return as_list(powershell(
        HELPER_PROCESSES + ' | '
        'ForEach-Object { (Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User } | ConvertTo-Json -Compress'))


def krot_processes():
    return as_list(powershell(
        'Get-CimInstance Win32_Process -Filter "Name=\'krot.exe\' OR Name=\'krot-cli.exe\'" | '
        'Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress'))


def wait(condition, what, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(1)
    raise AssertionError(f'Timed out: {what}')


def cli(config, *arguments, check=True, directory=INSTALL):
    result = run_captured([str(directory / 'krot-cli.exe'), '--config', str(config), *arguments])
    if check and result.returncode != 0:
        output = (result.stdout + result.stderr).decode('utf-8', 'replace')
        raise AssertionError(f'krot-cli {" ".join(arguments)}: {output}')
    return result


def attached(config, directory=INSTALL):
    result = cli(config, 'metrics', check=False, directory=directory)
    try:
        if result.returncode != 0:
            return False
        report = json.loads(result.stdout.decode('utf-8', 'replace'))
        return report.get('helper_attached') is True
    except json.JSONDecodeError:
        return False


def task_name(registration, executable):
    digest = hashlib.sha256(executable.replace('/', '\\').lower().encode()).hexdigest()
    return f'\\{registration}-logon-{digest[:8]}'


def task_exists(name):
    return run_captured(['schtasks', '/query', '/tn', name]).returncode == 0


def create_task(name, executable):
    run_captured(['schtasks', '/create', '/tn', name, '/tr', f'"{executable}" serve', '/sc', 'onlogon', '/f'],
                 check=True)


def run_values():
    return powershell(
        '$key = Get-Item HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run; '
        '@($key.GetValueNames() | Where-Object { $_ -like "krot-*" }) | ConvertTo-Json -Compress')


def check_installed(version):
    step('files, rights and registration')
    for name in FILES:
        assert (INSTALL / name).is_file(), f'missing {name}'
        check_admin_only(INSTALL / name)
    check_admin_only(INSTALL)
    data = check_admin_only(DATA, owners=(SYSTEM, ADMINISTRATORS))
    assert data['protected'], 'ProgramData\\KROT inherits access rules'
    assert {rule['sid'] for rule in as_list(data['rules'])} <= {SYSTEM, ADMINISTRATORS}, data
    assert SHORTCUT.is_file(), 'no Start menu shortcut'
    entries = uninstall_entries()
    assert len(entries) == 1 and entries[0]['DisplayVersion'] == version, entries
    state = service()
    assert state and state['State'] == 'Running' and state['StartMode'] == 'Auto', state
    assert state['StartName'] == 'LocalSystem', state
    assert state['PathName'].lower().startswith(f'"{INSTALL / "krot.exe"}" '.lower()), state


def check_interception(config):
    step('the installed КРОТ gets its helper from the service')
    cli(config, 'background')
    wait(lambda: attached(config), 'helper attached to the background КРОТ')
    owners = helper_owners()
    assert owners and all(owner == 'SYSTEM' for owner in owners), owners


def check_stopped(config):
    step('stop the background КРОТ and wait for its interception helper')
    cli(config, 'stop')
    pids = HELPER_PROCESSES + ' | Select-Object -ExpandProperty ProcessId | ConvertTo-Json -Compress'
    wait(lambda: not powershell(pids), 'helper ends with the background КРОТ', 30)


def upgrade_running(log, upgrade, config, directory=INSTALL):
    step(f'wait for running КРОТ from {directory}')
    background = subprocess.Popen([str(directory / 'krot.exe'), '--config', str(config), 'serve'],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait(lambda: attached(config, directory), 'old КРОТ is running with interception')
        assert background.poll() is None, 'the old КРОТ exited before upgrading'
        # Exercise the package's own process stop, without help from Restart Manager.
        msiexec(log, '/i', str(upgrade), 'MSIRESTARTMANAGERCONTROL=Disable')
        assert background.poll() is not None, 'the old КРОТ still runs after upgrading'
        check_no_reboot(log, directory)
    finally:
        if background.poll() is None:
            background.kill()
            background.wait(timeout=EXIT_TIMEOUT)


def check_package_update(work, config, args):
    import nt
    import winreg

    step('upgrade through the installed КРОТ update helper')
    msiexec(work / 'install-helper.log', '/i', str(args.package.resolve()))
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\KROT') as key:
            directory = Path(winreg.QueryValueEx(key, 'InstallDir')[0])
        with tempfile.TemporaryDirectory(prefix='.krot-update-') as folder:
            staging = Path(folder)
            helper = staging / 'installer.exe'
            package = staging / f'krot-{args.upgrade_version}-windows-x64.msi'
            shutil.copyfile(directory / 'krot.exe', helper)
            shutil.copyfile(args.upgrade, package)
            plan = staging / 'package.json'
            plan.write_text(json.dumps({
                'version': args.upgrade_version, 'config': str(config), 'directory': str(directory),
                'name': package.name, 'hash': sha256(package), 'size': package.stat().st_size,
            }), encoding='utf-8')
            # Keep the Windows verbatim prefix, as Rust canonicalize does. Success also
            # means the helper spawned the installed КРОТ again after msiexec returned.
            process = subprocess.Popen([helper, 'apply-package', nt._getfinalpathname(str(plan))],
                                       stdin=subprocess.DEVNULL)
            drive_wizard(process, f'КРОТ обновлён до версии {args.upgrade_version}. '
                         'Нажмите «Готово», чтобы запустить КРОТ.', from_app=True)
        check_installed(args.upgrade_version)
        cli(config, 'check')
    finally:
        entries = uninstall_entries()
        if entries:
            installed = args.upgrade if entries[0]['DisplayVersion'] == args.upgrade_version else args.package
            msiexec(work / 'remove-helper.log', '/x', str(installed.resolve()))
    assert not INSTALL.exists(), list(INSTALL.rglob('*'))
    assert not uninstall_entries(), 'the Installed apps entry remains'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--upgrade', type=Path, required=True, help='a package of a higher version')
    parser.add_argument('--version', required=True)
    parser.add_argument('--upgrade-version', required=True)
    args = parser.parse_args()
    if sys.platform != 'win32':
        raise SystemExit('Windows only')
    check_install_sequence(args.package.resolve())
    check_install_sequence(args.upgrade.resolve())
    work = Path(tempfile.mkdtemp(prefix='krot-installer-'))
    config = work / 'config.json'
    rule = {'id': 'curl', 'name': 'curl', 'path': r'C:\Windows\System32\curl.exe',
            'tunnel_id': 'absent', 'enabled': True, 'on_tunnel_down': 'block', 'children': False}
    (work / 'config.json.apps.json').write_text(json.dumps({'version': 1, 'rules': [rule]}), encoding='utf-8')
    installed = str(INSTALL / 'krot.exe')
    own_task = task_name('krot-0123456789abcdef', installed)
    foreign_task = task_name('krot-0123456789abcdef', r'C:\Portable\KROT\krot.exe')

    wizard(args.package.resolve(), f'КРОТ {args.version} установлен.', work / 'wizard-install.log')
    wizard(args.upgrade.resolve(), f'КРОТ обновлён до версии {args.upgrade_version}.',
           work / 'wizard-upgrade.log')
    assert [entry['DisplayVersion'] for entry in uninstall_entries()] == [args.upgrade_version]
    msiexec(work / 'wizard-remove.log', '/x', str(args.upgrade.resolve()))

    step('a running portable copy is already in the folder, with rights too wide')
    INSTALL.mkdir(parents=True)
    # A program of a higher version than the package's krot.exe, which Windows Installer would
    # keep, and one that runs, so that its file is in use while the package replaces it.
    stale = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'PING.EXE'
    (INSTALL / 'krot.exe').write_bytes(stale.read_bytes())
    for name in ('README.txt', 'krot.ico', 'LICENSE'):
        (INSTALL / name).write_text('portable copy', encoding='utf-8')
    run_captured(['icacls', str(INSTALL), '/grant', '*S-1-5-32-545:(OI)(CI)M'], check=True)
    portable = subprocess.Popen([str(INSTALL / 'krot.exe'), '-n', '600', '127.0.0.1'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    step('install')
    try:
        msiexec(work / 'install.log', '/i', str(args.package.resolve()))
        assert portable.poll() is not None, 'the portable copy in the folder still runs'
    finally:
        if portable.poll() is None:
            portable.kill()
            portable.wait(timeout=EXIT_TIMEOUT)
    assert sha256(INSTALL / 'krot.exe') != sha256(stale), 'the portable krot.exe stayed in place'
    check_no_reboot(work / 'install.log')
    assert sorted(path.name for path in INSTALL.iterdir()) == sorted(FILES), list(INSTALL.iterdir())
    check_installed(args.version)
    check_interception(config)
    step('enable autostart and register test tasks')
    cli(config, 'autostart', 'enable')
    assert run_values(), 'autostart did not create a Run value'
    create_task(own_task, installed)
    create_task(foreign_task, r'C:\Portable\KROT\krot.exe')
    check_stopped(config)

    step('upgrade with installed КРОТ running')
    upgrade_running(work / 'upgrade.log', args.upgrade.resolve(), config)
    check_installed(args.upgrade_version)
    assert run_values() and task_exists(own_task), 'the upgrade removed autostart'
    check_interception(config)

    step('remove with КРОТ running')
    msiexec(work / 'remove.log', '/x', str(args.upgrade.resolve()))
    assert not INSTALL.exists(), list(INSTALL.rglob('*'))
    assert not DATA.exists(), 'ProgramData\\KROT remains'
    assert not SHORTCUT.exists(), 'the Start menu shortcut remains'
    assert service() is None, 'the service remains'
    assert not uninstall_entries(), 'the Installed apps entry remains'
    assert powershell('Test-Path HKLM:\\SOFTWARE\\KROT | ConvertTo-Json') is False, 'HKLM\\SOFTWARE\\KROT remains'
    assert not as_list(run_values()), 'Run values remain'
    assert not task_exists(own_task), 'the logon task of the installed copy remains'
    assert task_exists(foreign_task), 'the task of another copy was removed'
    run_captured(['schtasks', '/delete', '/tn', foreign_task, '/f'], check=True)
    assert not krot_processes(), krot_processes()
    rules = run_captured(['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=KROT-service-relay'])
    assert rules.returncode != 0, 'firewall rules of the service remain'

    step('upgrade from a custom installation folder to the default folder')
    previous = PROGRAM_FILES / 'KROT installer test'
    msiexec(work / 'install-custom.log', '/i', str(args.package.resolve()), install_folder=previous)
    assert (previous / 'krot.exe').is_file(), previous
    upgrade_running(work / 'upgrade-custom.log', args.upgrade.resolve(), config, previous)
    assert not (previous / 'krot.exe').exists(), previous
    assert (INSTALL / 'krot.exe').is_file(), INSTALL
    msiexec(work / 'remove-relocated.log', '/x', str(args.upgrade.resolve()))
    assert not INSTALL.exists(), list(INSTALL.rglob('*'))
    check_package_update(work, config, args)
    step('done')


if __name__ == '__main__':
    main()
