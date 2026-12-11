"""Check the Rust executable against real loopback SSH; Python is test-only.

Run after cargo build: .venv/bin/python scripts/check_rust.py -v
KROT_RUST_BIN can select an independently built executable.
"""
import asyncio
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))

import asyncssh
from ssh_support import (Client, Config, Endpoint, FaultProxy, Frames, SSHFixtures, Server, Store, attach_udp, endpoint_path,
                         kill_group)


def _metadata_token(path):
    return json.loads(Path(path).read_text('utf-8'))['token']

# Tunnels listen on port 0, and the tests take the chosen port from the runtime state. KROT
# accepts port 0 only with this variable; every process the tests start inherits it.
os.environ['KROT_TEST_EPHEMERAL_PORTS'] = '1'

BINARY = Path(os.environ.get('KROT_RUST_BIN', ROOT / 'target' / 'debug' / ('krot-cli.exe' if os.name == 'nt' else 'krot-cli'))).resolve()


class RustIntegration(unittest.IsolatedAsyncioTestCase):
    server = SSHFixtures.server
    run_command = SSHFixtures.run_command
    tunnel = SSHFixtures.tunnel
    echo_bytes = SSHFixtures.echo_bytes
    exchange = SSHFixtures.exchange
    assert_closed = SSHFixtures.assert_closed

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='krot-rust-')
        self.path = Path(self.temp.name)
        self.store = Store(self.path / 'config.json')
        self.client = Client(self.store.path)
        self.connections, self.servers = set(), []
        self.auths, self.forwarded, self.prompts = [], [], []
        self.process = None
        self.echo = await asyncio.start_server(self.echo_bytes, '127.0.0.1', 0)
        self.echo_port = self.echo.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        with contextlib.suppress(Exception):
            await self.request('shutdown')
        if self.process:
            try:
                await asyncio.wait_for(self.process.wait(), 8)
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        for connection in list(self.connections):
            connection.abort()
        await asyncio.gather(*(c.wait_closed() for c in list(self.connections)), return_exceptions=True)
        for server in self.servers:
            server.close()
            await server.wait_closed()
        self.echo.close()
        await self.echo.wait_closed()
        self.temp.cleanup()

    @property
    def endpoint(self):
        return endpoint_path(self.store.path)

    @property
    def journal(self):
        path = Path(f'{self.store.path}.log')
        return path.read_text('utf-8') if path.exists() else ''

    def assert_journal_has_no(self, *secrets):
        journal = self.journal
        self.assertIn('Фоновый процесс запущен', journal)
        for secret in (*secrets, _metadata_token(self.endpoint)):
            self.assertNotIn(secret, journal)
        if os.name != 'nt':
            self.assertEqual(Path(f'{self.store.path}.log').stat().st_mode & 0o777, 0o600)

    async def connections_closed(self):
        async with asyncio.timeout(5):
            while self.connections:
                await asyncio.sleep(.02)

    async def request(self, command, payload=None):
        return await asyncio.to_thread(self.client.request, command, payload)

    async def cli(self, *args):
        proc = await asyncio.create_subprocess_exec(
            str(BINARY), '--config', str(self.store.path), *args,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), 20)
        return proc.returncode, out.decode('utf-8'), err.decode('utf-8')

    async def start(self, config, *, env=None):
        self.store.save(config)
        self.process = await asyncio.create_subprocess_exec(
            str(BINARY), '--config', str(self.store.path), 'serve',
            env=env,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        async with asyncio.timeout(15):
            while True:
                if self.process.returncode is not None:
                    self.fail((await self.process.stderr.read()).decode('utf-8'))
                try:
                    return await self.request('snapshot')
                except ValueError:
                    await asyncio.sleep(.03)

    async def wait(self, tunnel, expected=('running',), *, credentials=None, trust=True):
        credentials = credentials or {}
        last = None
        async with asyncio.timeout(30):
            while True:
                last = await self.request('snapshot')
                pending = last['prompts'].get(tunnel.id)
                if pending:
                    prompt = pending['request']
                    answer = trust if prompt['kind'] in ('trust', 'hostchanged') else credentials.get(prompt['endpoint']['port'])
                    if answer is not None:
                        self.prompts.append(prompt)
                        await self.request('answer', {'id': pending['id'], 'value': answer})
                status = last["runtimes"].get(tunnel.id, {})
                if status.get('state') in expected:
                    if status.get('port'):
                        # Keeps the last port after the tunnel stops, to check it is closed.
                        tunnel.port = status['port']
                    return status
                if status.get('state') == 'error' and 'error' not in expected:
                    self.fail(f"{tunnel.name}: {status.get('message')}")
                await asyncio.sleep(.025)

    async def pending(self, tunnel, kind):
        async with asyncio.timeout(20):
            while True:
                snapshot = await self.request('snapshot')
                pending = snapshot['prompts'].get(tunnel.id)
                if pending:
                    if pending['request']['kind'] == kind:
                        return pending
                    self.assertEqual(pending['request']['kind'], 'trust')
                    await self.request('answer', {'id':pending['id'], 'value':True})
                elif snapshot['runtimes'].get(tunnel.id, {}).get('state') == 'error':
                    self.fail(snapshot['runtimes'][tunnel.id]['message'])
                await asyncio.sleep(.025)

    async def udp_state(self, tunnel, expected, timeout=30):
        async with asyncio.timeout(timeout):
            while True:
                snapshot = await self.request('snapshot')
                runtime = snapshot.get('udp_runtimes', {}).get(tunnel.id, {})
                if runtime.get('state') == 'unavailable' and 'не содержит' in runtime.get('message', ''):
                    self.skipTest('this build embeds no UDP relay (KROT_RELAY_DIR was not set)')
                if runtime.get('state') in expected:
                    return snapshot, runtime
                await asyncio.sleep(.05)

    async def relay_removed(self, home, tunnel, timeout=20):
        """Removal runs on its own: wait until the relay has left the server and says so."""
        async with asyncio.timeout(timeout):
            while True:
                logs = '\n'.join((await self.request('snapshot'))['runtimes'].get(tunnel.id, {}).get('logs', []))
                if not (home / '.cache' / 'krot').exists() and 'помощник удалён с сервера' in logs:
                    return
                await asyncio.sleep(.05)

    async def udp_tunnel_on(self, home, **server):
        server = await self.server(shell_home=home, **server)
        tunnel = self.tunnel(server, kind='D')
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        return server, tunnel

    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell and relay')
    async def test_udp_relay_leaves_a_stopped_tunnels_server_and_a_replaced_server(self):
        home = self.path / 'server-a'
        home.mkdir()
        _, tunnel = await self.udp_tunnel_on(home)
        await self.udp_state(tunnel, ('running',))
        # Stopped tunnel: switching UDP off still removes the relay over a connection of its own.
        await self.request('stop', tunnel.id)
        self.assertTrue((home / '.cache' / 'krot').exists())
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': False})
        await self.relay_removed(home, tunnel)

        # Consent belongs to the server: moving the tunnel to B revokes it and cleans A.
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        await self.request('start', tunnel.id)
        await self.udp_state(tunnel, ('running',))
        other_home = self.path / 'server-b'
        other_home.mkdir()
        other = await self.server(shell_home=other_home)
        snapshot = await self.request('snapshot')
        moved = [{**t, 'server': {**t['server'], 'port': other.get_port()}} for t in snapshot['config']['tunnels']]
        await self.request('save_checked', {'before': snapshot['config'],
                                            'config': {**snapshot['config'], 'tunnels': moved}})
        await self.relay_removed(home, tunnel)
        settings = json.loads(self.store.path.with_name('config.json.udp.json').read_text('utf-8'))
        self.assertEqual(settings['tunnels'], {})
        await self.wait(tunnel)
        await asyncio.sleep(1)
        self.assertFalse((other_home / '.cache').exists(), 'B needs its own consent')
        self.assertEqual((await self.request('snapshot'))['udp_runtimes'][tunnel.id]['state'], 'off')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell and relay')
    async def test_udp_off_during_start_uploads_nothing_and_slow_cleanup_blocks_nothing(self):
        home = self.path / 'server-home'
        home.mkdir()
        self.exec_delay = 1.5
        _, tunnel = await self.udp_tunnel_on(home)
        await self.udp_state(tunnel, ('starting',))
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': False})
        await self.udp_state(tunnel, ('off',))
        # The probe that was under way does not lead to an upload or a start.
        await asyncio.sleep(4)
        self.assertFalse(any((home / '.cache' / 'krot').glob('krot-relay-*'))
                         if (home / '.cache' / 'krot').exists() else False)
        self.assertFalse([c for c, p in self.commands if 'exec "$f"' in c])

        # A slow server holds its own removal, never other commands.
        self.exec_delay = 0
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        await self.udp_state(tunnel, ('running',))
        self.exec_delay = 3
        started = asyncio.get_running_loop().time()
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': False})
        await self.request('snapshot')
        await self.request('stop', tunnel.id)
        self.assertLess(asyncio.get_running_loop().time() - started, 2)
        await self.relay_removed(home, tunnel)

    # The test server runs commands with the local /bin/sh and the embedded relay is a Linux
    # program, so these scenarios need Linux; the Windows client path has its own checks.
    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell and relay')
    async def test_udp_relay_is_uploaded_started_and_restarted_without_touching_tcp(self):
        home = self.path / 'server-home'
        home.mkdir()
        server = await self.server(shell_home=home)
        tunnel = self.tunnel(server, kind='D')
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        snapshot = await self.request('snapshot')
        self.assertEqual(snapshot['udp_runtimes'].get(tunnel.id, {}).get('state', 'off'), 'off')
        self.assertFalse((home / '.cache').exists(), 'nothing is uploaded without consent')

        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        settings = json.loads(self.store.path.with_name('config.json.udp.json').read_text('utf-8'))
        self.assertEqual(settings['tunnels'],
                         {tunnel.id: {'enabled': True, 'server': f'test@127.0.0.1:{server.get_port()}'}})
        snapshot, runtime = await self.udp_state(tunnel, ('running', 'unavailable'))
        self.assertEqual(runtime['state'], 'running', runtime.get('message'))
        self.assertEqual((runtime['level'], runtime['uploads']), (1, 1))
        relays = list((home / '.cache' / 'krot').iterdir())
        self.assertEqual(len(relays), 1)
        self.assertTrue(relays[0].name.startswith('krot-relay-'))
        self.assertEqual(relays[0].stat().st_mode & 0o777, 0o700)
        logs = '\n'.join(snapshot['runtimes'][tunnel.id]['logs'])
        self.assertIn('помощник загружен', logs)
        await self.exchange(tunnel.port, socks=True)

        async with asyncio.timeout(10):
            while not (await self.request('snapshot'))['udp_metrics'].get(tunnel.id, {}).get('rtt', {}).get('count'):
                await asyncio.sleep(.2)

        # Off stops the relay and takes it off the server; on again uploads it again.
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': False})
        await self.udp_state(tunnel, ('off',))
        await self.relay_removed(home, tunnel)
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        _, runtime = await self.udp_state(tunnel, ('running',))
        self.assertEqual((runtime['uploads'], runtime['starts']), (2, 2))

        # A relay that dies is started again; the tunnel itself keeps working.
        running = [process for command, process in self.commands
                   if 'exec "$f"' in command and process.returncode is None]
        self.assertEqual(len(running), 1)
        kill_group(running[0])
        # The restart can be faster than polling, so the start counter tells it happened.
        async with asyncio.timeout(30):
            while True:
                _, runtime = await self.udp_state(tunnel, ('running', 'unavailable', 'starting', 'waiting'))
                if runtime['state'] == 'running' and runtime['starts'] == 3:
                    break
                await asyncio.sleep(.05)
        self.assertEqual(runtime['uploads'], 2, 'a restart reuses the uploaded relay')
        await self.exchange(tunnel.port, socks=True)
        self.assertEqual((await self.request('snapshot'))['runtimes'][tunnel.id]['state'], 'running')

        # Deleting the tunnel takes its relay and its consent away.
        snapshot = await self.request('snapshot')
        await self.request('save_checked', {'before': snapshot['config'],
                                            'config': {**snapshot['config'], 'tunnels': []}})
        settings = json.loads(self.store.path.with_name('config.json.udp.json').read_text('utf-8'))
        self.assertEqual(settings['tunnels'], {})
        await self.relay_removed(home, tunnel)

    # The test server runs commands with the local /bin/sh and the embedded relay is a Linux
    # program, so these scenarios need Linux; the Windows client path has its own checks.
    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell and relay')
    async def test_helper_datagram_travels_through_ssh_and_the_relay_and_back(self):
        home = self.path / 'server-home'
        home.mkdir()
        server = await self.server(shell_home=home)
        tunnel = self.tunnel(server, kind='D')
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        rule = {'id': 'rule1', 'name': 'app', 'path': '/usr/bin/krot-test-app', 'tunnel_id': tunnel.id,
                'enabled': True, 'on_tunnel_down': 'block', 'children': True}
        await self.request('apps_save', {'before': [], 'rules': [rule]})
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        await self.udp_state(tunnel, ('running',))

        # The UDP echo server stands "behind" the SSH server.
        loop = asyncio.get_running_loop()
        seen = []

        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, address):
                seen.append(address)
                self.transport.sendto(b'echo:' + data, address)

        echo, _ = await loop.create_datagram_endpoint(Echo, local_addr=('127.0.0.1', 0))
        echo_port = echo.get_extra_info('sockname')[1]
        try:
            version = (await self.request('snapshot'))['version']
            # As the helper does once a second: the reply says the rule's UDP is up.
            reply = await self.request('divert_sync', {'version': version})
            self.assertEqual([(r['id'], r['udp']) for r in reply['rules']], [('rule1', True)])

            def exchange():
                with attach_udp(self.store.path) as channel:
                    channel.sendall(Frames.open(7, 'rule1') + Frames.send(7, '127.0.0.1', echo_port, b'ping'))
                    kind, body = Frames.read(channel)
                    return kind, body
            kind, body = await asyncio.to_thread(exchange)
            self.assertEqual(kind, Frames.RECV)
            self.assertEqual(int.from_bytes(body[:4], 'big'), 7)
            self.assertEqual(body[4:5], b'\x04')
            self.assertEqual(int.from_bytes(body[9:11], 'big'), echo_port)
            self.assertEqual(body[11:], b'echo:ping')
            self.assertEqual(len(seen), 1)
            snapshot = await self.request('snapshot')
            counters = snapshot['udp_rules']['rule1']
            self.assertEqual((counters['flows_total'], counters['sent']['datagrams'],
                              counters['received']['datagrams']), (1, 1, 1))
            metrics = snapshot['udp_metrics'][tunnel.id]
            self.assertGreaterEqual(metrics['sent']['datagrams'], 1)
            self.assertEqual(set(metrics['drops']), {'expired', 'overflow', 'size', 'channel', 'quic'})
            code, out, err = await self.cli('metrics', '--tunnel', tunnel.id)
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report['schema'], 1)
            self.assertEqual(report['tunnels'][tunnel.id]['state']['state'], 'running')
            self.assertEqual(report['rules']['rule1']['tunnel']['sent']['datagrams'], 1)
            code, out, _ = await self.cli('status')
            self.assertIn('UDP: работает, уровень 1', out)
        finally:
            echo.close()
        await self.exchange(tunnel.port, socks=True)

    async def test_udp_relay_reports_a_server_without_commands(self):
        server = await self.server()
        tunnel = self.tunnel(server, kind='D')
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        await self.request('udp_tunnel', {'id': tunnel.id, 'enabled': True})
        _, runtime = await self.udp_state(tunnel, ('unavailable',))
        self.assertIn('не разрешает выполнять команды', runtime['message'])
        await self.exchange(tunnel.port, socks=True)

    async def cli_long(self, *args, timeout=90):
        proc = await asyncio.create_subprocess_exec(
            str(BINARY), '--config', str(self.store.path), *args,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
        return proc.returncode, out.decode('utf-8'), err.decode('utf-8')

    async def finished_test(self, test, timeout=60):
        async with asyncio.timeout(timeout):
            while True:
                status = await self.request('test_status', {'id': test})
                if status['state'] != 'running':
                    return status
                await asyncio.sleep(.1)

    async def tunnel_unharmed(self, tunnel):
        """The tunnel still forwards over its first session."""
        await self.exchange(tunnel.port)
        snapshot = await self.request('snapshot')
        self.assertEqual(snapshot['runtimes'][tunnel.id]['state'], 'running')
        self.assertEqual(snapshot['links'][tunnel.id]['reconnects'], 0)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell on the server')
    async def test_speed_test_measures_the_tunnels_session_within_its_limit(self):
        home = self.path / 'home'
        home.mkdir()
        server = await self.server(shell_home=home)
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        code, out, err = await self.cli_long('test', tunnel.id, '--limit', '1', '--json')
        self.assertEqual(code, 0, err)
        self.assertIn('делит канал с трафиком приложений', err)
        report = json.loads(out)
        self.assertEqual((report['kind'], report['tunnel']), ('speed', tunnel.id))
        self.assertEqual((report['down_bytes'], report['up_bytes']), (1 << 20, 1 << 20))
        self.assertGreater(report['down_bps'], 0)
        self.assertGreater(report['up_bps'], 0)
        self.assertEqual(report['idle_rtt']['count'], 10)
        self.assertEqual((report['skipped'], report['notes']), ([], []))
        self.assertTrue([c for c, _ in self.commands if 'head -c' in c and c.endswith(' 1048576')])
        await self.tunnel_unharmed(tunnel)
        code, out, err = await self.cli_long('test', tunnel.name, '--limit', '1')
        self.assertEqual(code, 0, err)
        self.assertIn('Тест скорости туннеля «test»', out)
        self.assertIn('Скачивание', out)
        history = json.loads(Path(f'{self.store.path}.tests.json').read_text(encoding='utf-8'))
        self.assertEqual([t['state'] for t in history['tests']], ['done', 'done'])
        # The snapshot carries the last test of the tunnel for the window.
        self.assertEqual((await self.request('snapshot'))['tests'][tunnel.id]['state'], 'done')

    async def test_speed_test_without_commands_on_the_server_measures_the_delay(self):
        server = await self.server()
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        code, out, err = await self.cli_long('test', tunnel.id, '--json')
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report['idle_rtt']['count'], 10)
        self.assertIsNone(report['down_bps'])
        self.assertIn('не разрешает выполнять команды', report['skipped'][0])
        await self.tunnel_unharmed(tunnel)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell on the server')
    async def test_a_failed_or_cancelled_test_channel_leaves_the_tunnel(self):
        home = self.path / 'home'
        home.mkdir()
        server = await self.server(shell_home=home)
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)

        async def downloading():
            async with asyncio.timeout(20):
                while True:
                    running = [p for c, p in self.commands if 'urandom' in c and p.returncode is None]
                    if running:
                        return running[0]
                    await asyncio.sleep(.05)

        # The server ends the download: the step ends, the tunnel and its session stay.
        test = (await self.request('test_start', {'id': tunnel.id, 'kind': 'speed', 'limit_mb': 10000}))['id']
        with self.assertRaisesRegex(ValueError, 'уже идёт'):
            await self.request('test_start', {'id': tunnel.id, 'kind': 'speed'})
        kill_group(await downloading())
        status = await self.finished_test(test)
        self.assertEqual(status['state'], 'done', status)
        self.assertTrue(status['report']['notes'][0].startswith('Скачивание остановилось'), status)
        self.assertLess(status['report']['down_bytes'], 10000 << 20)
        await self.tunnel_unharmed(tunnel)

        # A cancelled test closes its channel; the server's command ends.
        self.commands.clear()
        test = (await self.request('test_start', {'id': tunnel.id, 'kind': 'speed', 'limit_mb': 10000}))['id']
        process = await downloading()
        await self.request('test_cancel', {'id': test})
        status = await self.finished_test(test)
        self.assertEqual(status['state'], 'cancelled')
        await asyncio.wait_for(process.wait(), 10)
        await self.tunnel_unharmed(tunnel)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'needs a Linux shell on the server')
    async def test_stability_test_goes_on_after_a_reconnect(self):
        home = self.path / 'home'
        home.mkdir()
        server = await self.server(shell_home=home)
        tunnel = self.tunnel(server)
        tunnel.reconnect = True
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        first = await self.wait(tunnel)
        run = asyncio.create_task(self.cli_long('test', tunnel.id, '--stability', '20s', '--json'))
        await asyncio.sleep(6)
        for connection in list(self.connections):
            connection.abort()
        code, out, err = await run
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report['kind'], 'stability')
        self.assertEqual(report['reconnects'], 1, report)
        self.assertEqual([e['kind'] for e in report['events']], ['disconnected', 'reconnected'])
        self.assertEqual(len(report['samples']), 1)
        self.assertEqual(report['down_bytes'], 256 * 1024)
        self.assertGreater(report['ping_sent'], 4)
        status = (await self.request('snapshot'))['runtimes'][tunnel.id]
        self.assertEqual(status['state'], 'running')
        self.assertNotEqual(status['started_at'], first['started_at'])

    async def test_cli_checks_without_display_or_writing_configuration(self):
        code, out, err = await self.cli('check')
        self.assertEqual(code, 0, err)
        self.assertIn('SSH не запускается', out)
        self.assertFalse(self.store.path.exists())
        self.store.path.write_text('{broken', encoding='utf-8')
        code, _, err = await self.cli('check')
        self.assertNotEqual(code, 0)
        self.assertIn('КРОТ', err)
        self.assertEqual(self.store.path.read_text(), '{broken')

    async def test_diagnose_reaches_kex_without_login_and_compares_the_saved_key(self):
        key = asyncssh.generate_private_key('ssh-ed25519')
        server = await self.server(key=key, password='secret')
        target = f'127.0.0.1:{server.get_port()}'
        code, out, err = await self.cli('diagnose', target, '--json', '--no-control')
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        ssh = [p for p in report['probes'] if p['kind'] == 'ssh_handshake']
        self.assertEqual([p['outcome'] for p in ssh], ['ok'])
        self.assertTrue(ssh[0]['banner'].startswith('SSH-2.0-'))
        self.assertTrue(ssh[0]['fingerprint'].startswith('SHA256:'))
        self.assertEqual([v['code'] for v in report['verdicts']], ['reachable'])
        self.assertLessEqual(report['connections'], 8)
        self.assertEqual(self.auths, [])
        self.assertFalse(self.store.known_hosts_path.exists())

        other = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()
        self.store.known_hosts_path.write_text(
            json.dumps({f'[127.0.0.1]:{server.get_port()}': other}), encoding='utf-8')
        code, out, err = await self.cli('diagnose', target, '--no-control', '--redact')
        self.assertEqual(code, 0, err)
        self.assertIn('Ключ узла отличается', out)
        self.assertNotIn('127.0.0.1', out)
        self.assertNotIn('SHA256:', out)
        self.assertEqual(json.loads(self.store.known_hosts_path.read_text())[f'[127.0.0.1]:{server.get_port()}'], other)

        # A bound socket that does not listen keeps its port closed for the whole check.
        with socket.socket() as closed:
            closed.bind(('127.0.0.1', 0))
            port = closed.getsockname()[1]
            code, out, err = await self.cli('diagnose', f'127.0.0.1:{port}', '--json', '--no-control')
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertIn('ssh_port_refused', [v['code'] for v in report['verdicts']])
        self.assertTrue(all(isinstance(p['outcome'], dict) for p in report['probes'] if p['kind'] == 'ssh_handshake'))

    async def test_local_remote_socks_and_listener_cleanup(self):
        server = await self.server()
        tunnels = [self.tunnel(server, kind=kind) for kind in ('L', 'R', 'D')]
        for index, tunnel in enumerate(tunnels):
            tunnel.name = f'tunnel-{index}'
        await self.start(Config(tunnels=tunnels))
        for tunnel in tunnels:
            await self.request('start', tunnel.id)
            status = await self.wait(tunnel)
            self.assertIsNotNone(status['started_at'])
            self.assertGreater(status['port'], 0, 'The runtime reports the chosen port')
            await self.exchange(tunnel.port, socks=tunnel.kind == 'D')
            # The session measurement: a ping answered and the forwarded bytes counted.
            async with asyncio.timeout(10):
                while not (await self.request('snapshot')).get('links', {}).get(tunnel.id, {}).get('rtt', {}).get('count'):
                    await asyncio.sleep(0.2)
            code, out, err = await self.cli('metrics', '--tunnel', tunnel.id)
            self.assertEqual(code, 0, err)
            link = json.loads(out)['link'][tunnel.id]
            self.assertEqual((link['rx_total'], link['tx_total'], link['reconnects']), (2400, 2400, 0))
            self.assertIsNotNone(link['rtt']['p50_us'])
            self.assertEqual([event['kind'] for event in link['events']], ['connected'])
            await self.request('stop', tunnel.id)
            self.assertNotIn('port', (await self.request('snapshot'))['runtimes'][tunnel.id])
            await self.assert_closed(tunnel.port)
            self.assertNotIn(tunnel.id, (await self.request('snapshot')).get('links', {}))
            saved = next(t for t in self.store.load().tunnels if t.id == tunnel.id)
            self.assertFalse(saved.enabled)
            self.assertEqual(saved.port, 0, 'The chosen port is not written to the configuration')
        self.assertEqual([p['kind'] for p in self.prompts], ['trust'])

    async def test_two_jumps_password_and_encrypted_key(self):
        key = asyncssh.generate_private_key('ssh-ed25519')
        key_path = self.path / 'encrypted key'
        key_path.write_bytes(key.export_private_key('openssh', passphrase='key-passphrase'))
        first = await self.server(password='jump-password')
        second = await self.server(client_key=key.convert_to_public())
        target = await self.server(password='target-password')
        tunnel = self.tunnel(target)
        tunnel.server.auth = 'password'
        tunnel.jumps_enabled = True
        tunnel.jumps = [Endpoint(host='127.0.0.1', port=first.get_port(), user='ops', auth='password'),
                        Endpoint(host='127.0.0.1', port=second.get_port(), user='deploy', auth='key', key=str(key_path))]
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel, credentials={first.get_port():'jump-password',second.get_port():'key-passphrase',target.get_port():'target-password'})
        await self.exchange(tunnel.port)
        self.assertEqual([p['kind'] for p in self.prompts], ['trust','password','trust','passphrase','trust','password'])
        snapshot = json.dumps(await self.request('snapshot'))
        for secret in ('jump-password','target-password','key-passphrase'):
            self.assertNotIn(secret, snapshot)
            self.assertNotIn(secret, self.store.path.read_text())
        self.assert_journal_has_no('jump-password', 'target-password', 'key-passphrase')
        self.assertIn(f'Туннель {tunnel.id}: Туннель работает', self.journal)
        await self.request('stop', tunnel.id)
        await self.assert_closed(tunnel.port)
        await self.connections_closed()

    @unittest.skipUnless(os.name != 'nt' and shutil.which('ssh-agent') and shutil.which('ssh-add'),
                         'Requires local OpenSSH agent executables')
    async def test_real_ssh_agent_signs_for_connection(self):
        key = asyncssh.generate_private_key('ssh-ed25519')
        key_path = self.path / 'agent_key'
        key_path.write_bytes(key.export_private_key())
        key_path.chmod(0o600)
        agent_path = str(self.path / 'agent.sock')
        agent = await asyncio.create_subprocess_exec(
            'ssh-agent', '-D', '-a', agent_path,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            async with asyncio.timeout(3):
                while not Path(agent_path).exists():
                    await asyncio.sleep(.01)
            environment = {**os.environ, 'SSH_AUTH_SOCK': agent_path}
            add = await asyncio.create_subprocess_exec(
                'ssh-add', str(key_path), env=environment,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            self.assertEqual(await add.wait(), 0)
            server = await self.server(client_key=key.convert_to_public())
            tunnel = self.tunnel(server)
            with patch.dict(os.environ, {'SSH_AUTH_SOCK': agent_path}):
                await self.start(Config(tunnels=[tunnel]))
            await self.request('start', tunnel.id)
            await self.wait(tunnel)
            await self.exchange(tunnel.port)
            self.assertEqual([p['kind'] for p in self.prompts], ['trust'])
            await self.request('shutdown')
            await self.process.wait()
        finally:
            agent.terminate()
            await agent.wait()

    @unittest.skipIf(os.name == 'nt', 'The agent double listens on a Unix socket')
    async def test_agent_key_that_cannot_sign_does_not_hide_the_next_key(self):
        broken = asyncssh.generate_private_key('ssh-ed25519')
        usable = asyncssh.generate_private_key('ssh-ed25519')
        signed = []

        def string(data):
            return len(data).to_bytes(4, 'big') + data

        async def agent(reader, writer):
            try:
                while True:
                    message = await reader.readexactly(int.from_bytes(await reader.readexactly(4), 'big'))
                    if message[0] == 11:  # SSH_AGENTC_REQUEST_IDENTITIES
                        reply = b'\x0c' + (2).to_bytes(4, 'big') + b''.join(
                            string(key.public_data) + string(b'test') for key in (broken, usable))
                    elif message[0] == 13:  # SSH_AGENTC_SIGN_REQUEST
                        size = int.from_bytes(message[1:5], 'big')
                        blob, rest = message[5:5 + size], message[5 + size:]
                        data = rest[4:4 + int.from_bytes(rest[:4], 'big')]
                        signed.append(blob == usable.public_data)
                        # The first key fails like a hardware key without its token.
                        reply = (b'\x0e' + string(usable.sign(data, b'ssh-ed25519'))
                                 if blob == usable.public_data else b'\x05')
                    else:
                        reply = b'\x05'
                    writer.write(string(reply))
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError):
                pass
            finally:
                writer.close()

        agent_path = str(self.path / 'agent.sock')
        listener = await asyncio.start_unix_server(agent, agent_path)
        try:
            server = await self.server(client_key=[broken.convert_to_public(), usable.convert_to_public()])
            tunnel = self.tunnel(server)
            with patch.dict(os.environ, {'SSH_AUTH_SOCK': agent_path}):
                await self.start(Config(tunnels=[tunnel]))
            await self.request('start', tunnel.id)
            await self.wait(tunnel)
            await self.exchange(tunnel.port)
            self.assertEqual(signed, [False, True], 'Both keys are offered in agent order')
        finally:
            listener.close()
            await listener.wait_closed()

    @unittest.skipIf(os.name == 'nt', 'Windows has no SIGTERM')
    async def test_sigterm_closes_tunnels_and_removes_the_daemon_address(self):
        server = await self.server()
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        self.assertTrue(self.endpoint.exists())
        self.process.terminate()
        self.assertEqual(await asyncio.wait_for(self.process.wait(), 8), 0)
        self.assertFalse(self.endpoint.exists(), 'A graceful stop removes the daemon address')
        await self.assert_closed(tunnel.port)
        await self.connections_closed()
        self.assertTrue(self.store.load().tunnels[0].enabled, 'SIGTERM keeps the restore choice')

    @unittest.skipIf(os.name == 'nt', 'Windows retries a refused loopback connection past the client timeout')
    async def test_cli_reports_a_killed_daemon_as_not_running(self):
        await self.start(Config())
        self.process.kill()
        await self.process.wait()
        self.assertTrue(self.endpoint.exists(), 'A killed daemon cannot remove its address')
        for command in ('status', 'stop'):
            code, out, err = await self.cli(command)
            self.assertEqual(code, 0, err)
            self.assertIn('не запущен', out)

    @unittest.skipIf(os.name == 'nt', 'Windows retries a refused loopback connection past the client timeout')
    async def test_journal_keeps_the_events_before_a_kill(self):
        server = await self.server()
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        await self.wait(tunnel)
        self.process.kill()
        await self.process.wait()
        await self.start(self.store.load())
        await self.wait(tunnel)
        lines = self.journal.splitlines()
        starts = [i for i, line in enumerate(lines) if 'Фоновый процесс запущен' in line]
        running = [i for i, line in enumerate(lines) if f'Туннель {tunnel.id}: Туннель работает' in line]
        self.assertEqual(len(starts), 2, lines)
        self.assertTrue(running and running[0] < starts[1], 'Events of the killed process stay in the file')
        self.assertRegex(lines[running[0]], r'^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} [+-]\d\d:\d\d INFO  ')
        await self.request('shutdown')
        await asyncio.wait_for(self.process.wait(), 8)
        self.assertIn('Фоновый процесс остановлен, PID', self.journal.splitlines()[-1])
        code, out, err = await self.cli('diagnostics')
        self.assertEqual(code, 0, err)
        self.assertIn(f'{self.store.path}.log', out)

    async def test_journal_samples_only_running_tunnels_without_logging_secrets(self):
        password = 'only-in-memory-journal-password'
        server = await self.server(password=password)
        running = self.tunnel(server)
        running.name = 'private-tunnel-name'
        running.server.auth = 'password'
        idle = self.tunnel(server)
        idle.name = 'idle'
        await self.start(Config(tunnels=[running, idle]),
                         env={**os.environ, 'KROT_TEST_LINK_JOURNAL': '1'})
        await self.request('start', running.id)
        await self.wait(running, credentials={server.get_port(): password})
        await self.exchange(running.port)

        marker = 'link_sample '
        async with asyncio.timeout(10):
            while True:
                # Only the message after the journal timestamp and level can be a sample.
                messages = [line.split(maxsplit=4)[-1] for line in self.journal.splitlines() if line]
                samples = [message for message in messages if message.startswith(marker)]
                rows = [json.loads(message[len(marker):]) for message in samples]
                if len(rows) >= 2 and any(row['metrics']['ping_sent'] for row in rows):
                    break
                await asyncio.sleep(.1)

        self.assertEqual({row['tunnel_id'] for row in rows}, {running.id})
        self.assertNotIn(running.name, '\n'.join(samples))
        self.assertNotIn(running.server.host, '\n'.join(samples))
        metrics = [row['metrics'] for row in rows]
        self.assertTrue(any(sample['rx_bps'] > 0 for sample in metrics))
        self.assertTrue(any(sample['tx_bps'] > 0 for sample in metrics))
        for sample in metrics:
            self.assertEqual(set(sample), {'interval_ms', 'p50_us', 'p95_us', 'ping_sent',
                                           'ping_lost', 'rx_bps', 'tx_bps', 'stalls',
                                           'reconnects', 'uptime_s'})
            self.assertGreater(sample['interval_ms'], 0)
            self.assertEqual((sample['ping_lost'], sample['stalls'], sample['reconnects']), (0, 0, 0))
            if sample['ping_sent']:
                self.assertLessEqual(sample['p50_us'], sample['p95_us'])
        self.assert_journal_has_no(password)

    async def test_deferred_password_does_not_block_other_tunnel(self):
        protected = await self.server(password='only-in-memory')
        normal = await self.server()
        waiting = self.tunnel(protected)
        waiting.name = 'waiting'
        waiting.server.auth = 'password'
        waiting.enabled = True
        running = self.tunnel(normal)
        running.name = 'running'
        running.enabled = True
        await self.start(Config(tunnels=[waiting,running]))
        pending = await self.pending(waiting, 'password')
        await self.wait(running)
        await self.exchange(running.port)
        with self.assertRaises(ValueError):
            await self.request('answer', {'id':pending['id'],'value':True})
        self.assertEqual((await self.request('snapshot'))['prompts'][waiting.id]['id'], pending['id'])
        await self.request('answer', {'id':pending['id'],'value':'only-in-memory'})
        await self.wait(waiting)
        self.assertIn('Команда «answer» не выполнена', self.journal, 'The internal reason stays in the journal')
        self.assert_journal_has_no('only-in-memory')
        await self.wait(waiting)
        await self.exchange(waiting.port)

    async def test_changed_key_requires_confirmation_before_authentication(self):
        original = await self.server(password='key-check-password')
        port = original.get_port()
        tunnel = self.tunnel(original)
        tunnel.server.auth = 'password'
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start',tunnel.id)
        await self.wait(tunnel,credentials={port:'key-check-password'})
        await self.request('stop',tunnel.id)
        trust_before = self.store.known_hosts_path.read_bytes()
        original.close()
        await original.wait_closed()
        await self.server(port=port,password='key-check-password')
        auth_count = len(self.auths)
        await self.request('start',tunnel.id)
        pending = await self.pending(tunnel,'hostchanged')
        self.assertNotEqual(pending['request']['old_fingerprint'],pending['request']['new_fingerprint'])
        await self.request('answer',{'id':pending['id'],'value':False})
        await self.wait(tunnel,('error',),trust=False)
        self.assertEqual(len(self.auths),auth_count, 'Changed host must be accepted before any password is sent')
        self.assertEqual(self.store.known_hosts_path.read_bytes(),trust_before)
        await self.request('start',tunnel.id)
        await self.wait(tunnel,credentials={port:'key-check-password'})
        await self.exchange(tunnel.port)
        self.assertNotEqual(self.store.known_hosts_path.read_bytes(),trust_before)

    async def test_immediate_cancel_and_shutdown_preserve_intent(self):
        server = await self.server()
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start',tunnel.id)
        await self.request('stop',tunnel.id)
        snapshot = await self.request('snapshot')
        self.assertFalse(snapshot['prompts'])
        # A cancelled start reports no listener: its port, if one was chosen, is closed.
        self.assertEqual(snapshot['runtimes'][tunnel.id]['state'],'stopped')
        self.assertNotIn('port',snapshot['runtimes'][tunnel.id])
        await self.request('start',tunnel.id)
        await self.wait(tunnel)
        await self.request('shutdown')
        await asyncio.wait_for(self.process.wait(),8)
        self.assertFalse(self.endpoint.exists())
        self.assertTrue(self.store.load().tunnels[0].enabled)
        await self.assert_closed(tunnel.port)

    async def wait_for_replacement(self, tunnel, timeout=18):
        async with asyncio.timeout(timeout):
            while True:
                snapshot = await self.request('snapshot')
                self.assertFalse(snapshot['prompts'])
                status = snapshot['runtimes'][tunnel.id]
                states = ('running', 'reconnecting') if tunnel.kind == 'R' else ('running',)
                self.assertIn(status['state'], states)
                if any('SSH-сессия заменена' in line for line in status['logs']):
                    self.assertEqual(status['state'], 'running')
                    self.assertIn('После: RTT', '\n'.join(status['logs']))
                    self.assertIn('SSH-сессия заменена', self.journal)
                    return status
                await asyncio.sleep(.05)

    async def test_rotation_keeps_local_port_and_drains_existing_tcp_stream(self):
        server = await self.server()
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy)
            await self.start(Config(tunnels=[tunnel]))
            await self.request('start', tunnel.id)
            first = await self.wait(tunnel)
            reader, writer = await asyncio.open_connection('127.0.0.1', tunnel.port)
            before, after = os.urandom(65536), os.urandom(65536)
            try:
                writer.write(before)
                await writer.drain()
                prefix = await asyncio.wait_for(reader.readexactly(len(before)), 3)
                original = proxy.connections[0]
                started = time.monotonic()
                original.blackhole()
                status = await self.wait_for_replacement(tunnel)
                self.assertLessEqual(time.monotonic() - started, 18)
                self.assertEqual(first['port'], status['port'])
                self.assertEqual(len(proxy.connections), 2)
                await self.exchange(tunnel.port)
                original.restore()
                writer.write(after)
                await writer.drain()
                suffix = await asyncio.wait_for(reader.readexactly(len(after)), 3)
                self.assertEqual(hashlib.sha256(prefix + suffix).digest(),
                                 hashlib.sha256(before + after).digest())
            finally:
                writer.close()
                await writer.wait_closed()

    async def test_sustained_idle_delay_re_registers_remote_port(self):
        server = await self.server()
        self.remote_forwarded = []
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy, kind='R')
            await self.start(Config(tunnels=[tunnel]),
                             env={**os.environ, 'KROT_TEST_ROTATION_DEGRADATION_MS': '1500'})
            await self.request('start', tunnel.id)
            first = await self.wait(tunnel)
            await self.exchange(first['port'])
            async with asyncio.timeout(5):
                while not (await self.request('snapshot'))['links'][tunnel.id]['rtt']['count']:
                    await asyncio.sleep(.05)
            proxy.connections[0].delay(.08)
            status = await self.wait_for_replacement(tunnel)
            self.assertEqual(first['port'], status['port'])
            self.assertEqual(len(self.remote_forwarded), 2)
            self.assertIsNot(self.remote_forwarded[0][0], self.remote_forwarded[1][0])
            self.assertEqual(self.remote_forwarded[1][1], first['port'])
            await self.exchange(status['port'])

    async def test_remote_rotation_waits_for_a_late_cancel_reply(self):
        requests = asyncio.Queue()
        method = '_process_cancel_tcpip_forward_global_request'
        original = getattr(asyncssh.SSHServerConnection, method)

        def hold_cancel_reply(connection, packet):
            requests.put_nowait((connection, packet))

        server = await self.server()
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy, kind='R')
            self.assertFalse(tunnel.reconnect)
            await self.start(Config(tunnels=[tunnel]),
                             env={**os.environ, 'KROT_TEST_ROTATION_DEGRADATION_MS': '1500'})
            await self.request('start', tunnel.id)
            first = await self.wait(tunnel)
            reader, writer = await asyncio.open_connection('127.0.0.1', first['port'])

            async def echo(payload):
                writer.write(payload)
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(len(payload)), 3), payload)

            try:
                await echo(b'before rotation')
                async with asyncio.timeout(5):
                    while not (await self.request('snapshot'))['links'][tunnel.id]['rtt']['count']:
                        await asyncio.sleep(.05)
                with patch.object(asyncssh.SSHServerConnection, method, hold_cancel_reply):
                    proxy.connections[0].delay(.08)
                    connection, packet = await asyncio.wait_for(requests.get(), 18)
                    # Exceed the previous deadline, with the original TCP stream still usable.
                    await asyncio.sleep(2.2)
                    status = (await self.request('snapshot'))['runtimes'][tunnel.id]
                    self.assertEqual(status['state'], 'reconnecting')
                    self.assertNotIn('port', status)
                    await echo(b'while the cancel is unanswered')
                    original(connection, packet)
                    status = await self.wait_for_replacement(tunnel, timeout=5)
                    self.assertEqual(status['port'], first['port'])
                    await self.exchange(first['port'])
                    await echo(b'after registration on the candidate')
            finally:
                writer.close()
                await writer.wait_closed()

    async def test_remote_rotation_keeps_candidate_when_old_session_closes_after_cancel(self):
        server = await self.server()
        self.remote_forwarded = []
        requested = asyncio.Event()
        register = asyncio.Event()
        original = Server.server_requested

        async def hold_candidate_registration(owner, host, port):
            accepted = original(owner, host, port)
            if len(self.remote_forwarded) == 2:
                requested.set()
                await register.wait()
            return accepted

        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy, kind='R')
            self.assertFalse(tunnel.reconnect)
            with patch.object(Server, 'server_requested', hold_candidate_registration):
                await self.start(Config(tunnels=[tunnel]),
                                 env={**os.environ, 'KROT_TEST_ROTATION_DEGRADATION_MS': '1500'})
                await self.request('start', tunnel.id)
                first = await self.wait(tunnel)
                async with asyncio.timeout(5):
                    while not (await self.request('snapshot'))['links'][tunnel.id]['rtt']['count']:
                        await asyncio.sleep(.05)
                proxy.connections[0].delay(.08)
                await asyncio.wait_for(requested.wait(), 18)
                old = self.remote_forwarded[0][0]
                try:
                    # Reaching the candidate's registration proves the old session already
                    # acknowledged cancel. Keep the candidate pending across old-link checks.
                    old.abort()
                    await old.wait_closed()
                    await asyncio.sleep(.5)
                    status = (await self.request('snapshot'))['runtimes'][tunnel.id]
                    self.assertEqual(status['state'], 'reconnecting')
                    self.assertNotIn('port', status)
                finally:
                    register.set()
                status = await self.wait_for_replacement(tunnel, timeout=5)
            self.assertEqual(status['port'], first['port'])
            self.assertEqual(len(self.remote_forwarded), 2)
            await self.exchange(first['port'])

    async def test_remote_rotation_recovers_after_candidate_and_rollback_refuse_port(self):
        server = await self.server()
        self.remote_forwarded = []
        original = Server.server_requested

        def reject_candidate_and_rollback(owner, host, port):
            accepted = original(owner, host, port)
            return accepted and len(self.remote_forwarded) not in (2, 3)

        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy, kind='R')
            self.assertFalse(tunnel.reconnect)
            with patch.object(Server, 'server_requested', reject_candidate_and_rollback):
                await self.start(Config(tunnels=[tunnel]),
                                 env={**os.environ, 'KROT_TEST_ROTATION_DEGRADATION_MS': '1500'})
                await self.request('start', tunnel.id)
                first = await self.wait(tunnel)
                async with asyncio.timeout(5):
                    while not (await self.request('snapshot'))['links'][tunnel.id]['rtt']['count']:
                        await asyncio.sleep(.05)
                proxy.connections[0].delay(.08)
                async with asyncio.timeout(20):
                    while len(self.remote_forwarded) < 4:
                        status = (await self.request('snapshot'))['runtimes'][tunnel.id]
                        self.assertNotEqual(status['state'], 'error')
                        await asyncio.sleep(.05)
                status = await self.wait(tunnel)
            self.assertEqual(status['port'], first['port'])
            self.assertEqual([port for _, port in self.remote_forwarded[1:]], [first['port']] * 3)
            await self.exchange(first['port'])

    async def test_failed_candidate_login_preserves_the_original_session(self):
        key = asyncssh.generate_private_key('ssh-ed25519')
        server = await self.server(client_key=key.convert_to_public())
        key_path = self.path / 'rotation-key'
        key_path.write_bytes(key.export_private_key())
        key_path.chmod(0o600)
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy)
            tunnel.server.auth = 'key'
            tunnel.server.key = str(key_path)
            await self.start(Config(tunnels=[tunnel]),
                             env={**os.environ, 'KROT_TEST_ROTATION_DEGRADATION_MS': '1500'})
            await self.request('start', tunnel.id)
            first = await self.wait(tunnel)
            async with asyncio.timeout(5):
                while not (await self.request('snapshot'))['links'][tunnel.id]['rtt']['count']:
                    await asyncio.sleep(.05)
            original = proxy.connections[0]
            self.reject_client_keys = True
            original.delay(.08)
            async with asyncio.timeout(18):
                while True:
                    snapshot = await self.request('snapshot')
                    self.assertFalse(snapshot['prompts'])
                    if 'Не удалось заменить SSH-сессию' in '\n'.join(snapshot['runtimes'][tunnel.id]['logs']):
                        break
                    await asyncio.sleep(.05)
            original.restore()
            self.assertEqual(len(proxy.connections), 2)
            self.assertEqual(snapshot['links'][tunnel.id]['reconnects'], 0)
            self.assertEqual(snapshot['runtimes'][tunnel.id]['started_at'], first['started_at'])
            await self.exchange(first['port'])

    async def test_rotation_with_a_password_only_offers_manual_reconnect(self):
        server = await self.server(password='interactive-rotation-password')
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy)
            tunnel.server.auth = 'password'
            await self.start(Config(tunnels=[tunnel]))
            await self.request('start', tunnel.id)
            await self.wait(tunnel, credentials={proxy.get_port(): 'interactive-rotation-password'})
            proxy.connections[0].blackhole()
            async with asyncio.timeout(18):
                while True:
                    snapshot = await self.request('snapshot')
                    self.assertFalse(snapshot['prompts'])
                    if 'Переподключите туннель вручную' in '\n'.join(snapshot['runtimes'][tunnel.id]['logs']):
                        break
                    await asyncio.sleep(.05)
            self.assertEqual(len(proxy.connections), 1)
            self.assertEqual(snapshot['links'][tunnel.id]['reconnects'], 0)
            self.assert_journal_has_no('interactive-rotation-password')

    async def test_rotation_can_be_turned_off_per_tunnel(self):
        server = await self.server()
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy)
            tunnel.rotate_session = False
            await self.start(Config(tunnels=[tunnel]),
                             env={**os.environ, 'KROT_TEST_ROTATION_DEGRADATION_MS': '1500'})
            await self.request('start', tunnel.id)
            first = await self.wait(tunnel)
            async with asyncio.timeout(5):
                while not (await self.request('snapshot'))['links'][tunnel.id]['rtt']['count']:
                    await asyncio.sleep(.05)
            proxy.connections[0].delay(.08)
            await asyncio.sleep(13)
            snapshot = await self.request('snapshot')
            self.assertEqual(len(proxy.connections), 1)
            self.assertEqual(snapshot['links'][tunnel.id]['reconnects'], 0)
            self.assertEqual(snapshot['runtimes'][tunnel.id]['started_at'], first['started_at'])
            await self.exchange(first['port'])

    async def test_a_healthy_large_transfer_does_not_replace_the_session(self):
        server = await self.server()
        async with FaultProxy(server.get_port()) as proxy:
            tunnel = self.tunnel(proxy)
            await self.start(Config(tunnels=[tunnel]))
            await self.request('start', tunnel.id)
            await self.wait(tunnel)
            reader, writer = await asyncio.open_connection('127.0.0.1', tunnel.port)
            payload = os.urandom(65536)
            try:
                for _ in range(32):
                    writer.write(payload)
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(len(payload)), 3), payload)
            finally:
                writer.close()
                await writer.wait_closed()
            snapshot = await self.request('snapshot')
            self.assertEqual(snapshot['links'][tunnel.id]['reconnects'], 0)
            self.assertEqual(len(proxy.connections), 1)

    async def test_local_reconnect_rejects_connections_while_waiting_for_host_key(self):
        originals = [await self.server(), await self.server()]
        tunnels = [self.tunnel(server, kind=kind) for server, kind in zip(originals, ('L', 'D'))]
        for tunnel in tunnels:
            tunnel.name = tunnel.kind
            tunnel.reconnect = True
        await self.start(Config(tunnels=tunnels))
        for tunnel, original in zip(tunnels, originals):
            with self.subTest(kind=tunnel.kind):
                server_port = original.get_port()
                await self.request('start', tunnel.id)
                first = await self.wait(tunnel)
                original.close()
                for connection in list(self.connections):
                    connection.abort()
                await original.wait_closed()
                await self.server(port=server_port)
                pending = await self.pending(tunnel, 'hostchanged')

                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection('127.0.0.1', first['port']), 2)
                try:
                    try:
                        self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b'')
                    except ConnectionResetError:
                        pass  # A reset is also a prompt rejection on Windows.
                finally:
                    writer.close()
                    with contextlib.suppress(ConnectionResetError):
                        await writer.wait_closed()
                await self.request('answer', {'id': pending['id'], 'value': True})
                ready = await self.wait(tunnel)
                self.assertEqual(ready['port'], first['port'])
                await self.exchange(first['port'], socks=tunnel.kind == 'D')
                await self.request('stop', tunnel.id)

    async def test_network_reconnect_reuses_memory_password(self):
        server = await self.server(password='memory-password')
        tunnel = self.tunnel(server)
        tunnel.server.auth = 'password'
        tunnel.reconnect = True
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start',tunnel.id)
        first = await self.wait(tunnel,credentials={server.get_port():'memory-password'})
        for connection in list(self.connections):
            connection.abort()
        async with asyncio.timeout(20):
            while True:
                snapshot = await self.request('snapshot')
                self.assertFalse(snapshot['prompts'])
                status = snapshot['runtimes'][tunnel.id]
                if status['state'] == 'running' and status['started_at'] != first['started_at']:
                    break
                await asyncio.sleep(.05)
        self.assertEqual(status['port'], first['port'])
        await self.exchange(status['port'])

    async def test_background_command_detaches_and_duplicate_owner_fails(self):
        self.store.save(Config())
        code, out, err = await self.cli('background')
        self.assertEqual(code,0,err)
        self.assertIn('в фоне',out)
        self.assertEqual((await self.request('snapshot'))['config']['version'],1)
        code, _, _ = await self.cli('serve')
        self.assertNotEqual(code,0)
        code, _, err = await self.cli('stop')
        self.assertEqual(code,0,err)

    async def test_ipc_rejects_unknown_commands_and_corrupt_configuration(self):
        await self.start(Config())
        for command,payload in [('not-a-command',{'password':'must-not-echo'}),('save',{'version':1,'settings':{},'tunnels':[],'password':'must-not-echo'})]:
            with self.assertRaises(ValueError) as error:
                await self.request(command,payload)
            self.assertNotIn('must-not-echo',str(error.exception))
        with self.assertRaises(ValueError):
            await self.request('answer', {'id': 'missing', 'value': {'must-not-echo': 'must-not-echo'}})
        with self.assertRaises(ValueError):
            await self.request('udp_tunnel', {'id': 'must-not-echo', 'enabled': 'must-not-echo'})
        self.assertIn('Команда «udp_tunnel» не выполнена', self.journal)
        self.assert_journal_has_no('must-not-echo')
        self.assertEqual((await self.request('snapshot'))['config']['tunnels'],[])
        if os.name != 'nt':
            self.assertEqual(self.endpoint.stat().st_mode & 0o777,0o600)

    async def test_native_client_rejects_fake_server_before_sending_token(self):
        received = []
        finished = asyncio.Event()
        async def fake(reader, writer):
            try:
                received.append(await reader.readline())
                writer.write(json.dumps({'proof':'0' * 64}).encode() + b'\n')
                await writer.drain()
                received.append(await reader.read())
            finally:
                writer.close()
                finished.set()
        server = await asyncio.start_server(fake,'127.0.0.1',0)
        self.servers.append(server)
        self.store.save(Config())
        self.endpoint.write_text(json.dumps({'port':server.sockets[0].getsockname()[1],'token':'a' * 64}))
        code, _, _ = await self.cli('status')
        self.assertNotEqual(code,0)
        await asyncio.wait_for(finished.wait(),3)
        self.assertEqual(set(json.loads(received[0])),{'nonce'})
        self.assertEqual(received[1],b'', 'Client must not send its bearer token to an unverified server')
        self.endpoint.unlink()

    async def test_activation_preserves_running_tunnel(self):
        server = await self.server()
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start', tunnel.id)
        state = await self.wait(tunnel)
        before = await self.request('snapshot')
        self.assertEqual(before['activation'], 0)
        with self.assertRaises(ValueError):
            await self.request('activate', 'invalid')
        await self.request('activate')
        await self.request('activate')
        after = await self.request('snapshot')
        self.assertEqual(after['activation'], 2)
        self.assertEqual(after['runtimes'][tunnel.id]['started_at'], state['started_at'])
        self.assertEqual(after['config'], before['config'])
        await self.exchange(tunnel.port)

    async def test_stale_settings_save_cannot_restart_stopped_tunnel(self):
        server = await self.server()
        tunnel = self.tunnel(server)
        await self.start(Config(tunnels=[tunnel]))
        await self.request('start',tunnel.id)
        await self.wait(tunnel)
        before = (await self.request('snapshot'))['config']
        candidate = json.loads(json.dumps(before))
        candidate['settings']['motion'] = False
        await self.request('stop',tunnel.id)
        with self.assertRaisesRegex(ValueError,'Конфигурация изменилась'):
            await self.request('save_checked',{'before':before,'config':candidate})
        self.assertFalse(self.store.load().tunnels[0].enabled)
        self.assertEqual((await self.request('snapshot'))['runtimes'][tunnel.id]['state'],'stopped')
        await self.assert_closed(tunnel.port)
        fresh = (await self.request('snapshot'))['config']
        candidate = json.loads(json.dumps(fresh))
        candidate['settings']['motion'] = False
        await self.request('save_checked',{'before':fresh,'config':candidate})
        self.assertFalse(self.store.load().settings.motion)
        self.assertFalse(self.store.load().tunnels[0].enabled)


if __name__ == '__main__':
    if not BINARY.is_file():
        raise SystemExit(f'Build Rust first: cargo build (missing {BINARY})')
    unittest.main()
