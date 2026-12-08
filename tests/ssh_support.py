"""Independent loopback SSH server, JSON fixtures and authenticated test IPC.

Configuration objects only describe test input; the Rust executable validates it.
"""
import asyncio
import contextlib
from dataclasses import asdict, dataclass, field
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import time
from uuid import uuid4

import asyncssh

MAX_MESSAGE_BYTES = 8 * 1024 * 1024
AUTH_TIMEOUT = 2.0
REQUEST_TIMEOUT = 15.0
# A probe that neither connects nor is refused this long means the listener is still there.
PROBE_TIMEOUT = 10.0
# How long a listener may keep accepting probes after its tunnel stops.
CLOSE_TIMEOUT = 3.0


@dataclass
class Endpoint:
    host: str = ''
    port: int = 22
    user: str = ''
    auth: str = 'agent'
    key: str = '~/.ssh/id_ed25519'


@dataclass
class Tunnel:
    id: str = field(default_factory=lambda: uuid4().hex)
    name: str = ''
    kind: str = 'L'
    server: Endpoint = field(default_factory=Endpoint)
    bind: str = '127.0.0.1'
    port: int = 8080
    target: str = ''
    target_port: int = 80
    reconnect: bool = True
    rotate_session: bool = True
    jumps_enabled: bool = False
    jumps: list[Endpoint] = field(default_factory=list)
    enabled: bool = False


@dataclass
class Settings:
    theme: str = 'dark'
    motion: bool = True
    splash: bool = True


@dataclass
class Config:
    tunnels: list[Tunnel] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)


class Store:
    def __init__(self, path):
        self.path = Path(path).resolve()

    @property
    def known_hosts_path(self):
        return self.path.with_name(self.path.name + '.known_hosts.json')

    def save(self, config):
        data = {'version': 1, **asdict(config)}
        for tunnel in data['tunnels']:
            if tunnel['rotate_session']:
                del tunnel['rotate_session']
        self.path.write_text(json.dumps(data, ensure_ascii=False, allow_nan=False),
                             encoding='utf-8')

    def load(self):
        data = json.loads(self.path.read_text(encoding='utf-8'))
        tunnels = []
        for item in data['tunnels']:
            item['server'] = Endpoint(**item['server'])
            item['jumps'] = [Endpoint(**hop) for hop in item['jumps']]
            tunnels.append(Tunnel(**item))
        return Config(tunnels=tunnels, settings=Settings(**data['settings']))


def endpoint_path(path: Path) -> Path:
    return Path(path).with_name(Path(path).name + '.background.json')


def _json(raw: bytes):
    def invalid_constant(value):
        raise ValueError('Недопустимое число JSON.')
    return json.loads(raw.decode('utf-8'), parse_constant=invalid_constant)


def _metadata(path: Path) -> dict:
    with path.open('rb') as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('Некорректный адрес фонового процесса.')
    data = _json(raw)
    if (not isinstance(data, dict) or set(data) != {'port', 'token'}
            or type(data['port']) is not int or not 1 <= data['port'] <= 65535
            or not isinstance(data['token'], str)
            or re.fullmatch('[0-9a-f]{64}', data['token']) is None):
        raise ValueError('Некорректный адрес фонового процесса.')
    return data


def _receive_line(connection: socket.socket, deadline: float, max_bytes: int) -> bytes:
    raw = bytearray()
    while len(raw) <= max_bytes and b'\n' not in raw:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.settimeout(remaining)
        chunk = connection.recv(min(65536, max_bytes + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    if len(raw) > max_bytes or not raw.endswith(b'\n'):
        raise ValueError('Некорректный ответ фонового процесса.')
    return bytes(raw)


def _handshake(connection: socket.socket, token: str, deadline: float) -> None:
    """Prove that the listener knows `token` before the token itself is sent."""
    nonce = secrets.token_hex(32)
    connection.settimeout(max(.001, deadline - time.monotonic()))
    connection.sendall(json.dumps({'nonce': nonce}).encode('ascii') + b'\n')
    proof = _json(_receive_line(connection, deadline, 4096))
    expected = hmac.digest(token.encode('ascii'), nonce.encode('ascii'), 'sha256').hex()
    if (not isinstance(proof, dict) or set(proof) != {'proof'}
            or not isinstance(proof['proof'], str)
            or re.fullmatch('[0-9a-f]{64}', proof['proof']) is None
            or not hmac.compare_digest(proof['proof'], expected)):
        raise ValueError('Не удалось подтвердить фоновый процесс КРОТ.')


class Client:
    def __init__(self, path: Path):
        self.path = Path(path).expanduser().resolve()

    def request(self, command: str, payload=None):
        return self._request(command, payload, REQUEST_TIMEOUT)

    def _request(self, command: str, payload=None, timeout=REQUEST_TIMEOUT):
        try:
            if not isinstance(command, str):
                raise ValueError('Некорректная команда.')
            metadata = _metadata(endpoint_path(self.path))
            request = json.dumps({'token': metadata['token'], 'command': command, 'payload': payload},
                                 ensure_ascii=False, allow_nan=False).encode('utf-8') + b'\n'
            if len(request) > MAX_MESSAGE_BYTES:
                raise ValueError('Запрос превышает допустимый размер.')
            deadline = time.monotonic() + timeout
            auth_deadline = min(deadline, time.monotonic() + AUTH_TIMEOUT)
            with socket.create_connection(('127.0.0.1', metadata['port']),
                                          timeout=min(timeout, AUTH_TIMEOUT)) as connection:
                _handshake(connection, metadata['token'], auth_deadline)
                connection.settimeout(max(.001, deadline - time.monotonic()))
                connection.sendall(request)
                raw = _receive_line(connection, deadline, MAX_MESSAGE_BYTES)
            response = _json(raw)
        except (OSError, UnicodeError, ValueError, TypeError, RecursionError) as exc:
            raise ValueError('Не удалось связаться с фоновым процессом КРОТ.') from exc
        if not isinstance(response, dict) or type(response.get('ok')) is not bool:
            raise ValueError('Некорректный ответ фонового процесса.')
        if response['ok'] is True and set(response) == {'ok', 'value'}:
            return response['value']
        if (response['ok'] is False and set(response) == {'ok', 'error'}
                and isinstance(response['error'], str) and len(response['error']) <= 4096):
            raise ValueError(response['error'])
        raise ValueError('Некорректный ответ фонового процесса.')


def attach_udp(path: Path, version: int = 1) -> socket.socket:
    """Open the helper's binary UDP channel like the elevated helper does."""
    metadata = _metadata(endpoint_path(Path(path).expanduser().resolve()))
    auth_deadline = time.monotonic() + AUTH_TIMEOUT
    connection = socket.create_connection(('127.0.0.1', metadata['port']), timeout=AUTH_TIMEOUT)
    try:
        _handshake(connection, metadata['token'], auth_deadline)
        deadline = time.monotonic() + REQUEST_TIMEOUT
        connection.settimeout(REQUEST_TIMEOUT)
        connection.sendall(json.dumps({'token': metadata['token'], 'command': 'udp_attach',
                                       'payload': {'version': version}}).encode('utf-8') + b'\n')
        response = _json(_receive_line(connection, deadline, MAX_MESSAGE_BYTES))
        if response != {'ok': True, 'value': {'version': version}}:
            raise ValueError(f'UDP-канал не открыт: {response}')
        connection.settimeout(5)
        return connection
    except BaseException:
        connection.close()
        raise


class Frames:
    """The UDP channel's frames, as the elevated helper writes and reads them."""
    OPEN, SEND, RECV, CLOSE = 0x40, 0x10, 0x11, 0x12

    @staticmethod
    def frame(kind: int, body: bytes) -> bytes:
        return (len(body) + 1).to_bytes(4, 'big') + bytes([kind]) + body

    @classmethod
    def open(cls, flow: int, rule: str) -> bytes:
        name = rule.encode('utf-8')
        return cls.frame(cls.OPEN, flow.to_bytes(4, 'big') + bytes([len(name)]) + name)

    @classmethod
    def send(cls, flow: int, host: str, port: int, data: bytes) -> bytes:
        address = bytes([4]) + socket.inet_aton(host) + port.to_bytes(2, 'big')
        return cls.frame(cls.SEND, flow.to_bytes(4, 'big') + address + data)

    @staticmethod
    def read(connection: socket.socket) -> tuple[int, bytes]:
        def exactly(count):
            data = b''
            while len(data) < count:
                chunk = connection.recv(count - len(data))
                if not chunk:
                    raise ConnectionError('channel closed')
                data += chunk
            return data
        length = int.from_bytes(exactly(4), 'big')
        body = exactly(length)
        return body[0], body[1:]


def kill_group(process):
    """Stop a command started by `run_command` together with everything it started."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


class FaultConnection:
    """Faults are scoped to this TCP connection and affect both directions."""

    def __init__(self):
        self.sent = 0
        self.received = 0
        self._mode = ('normal', 0, 0)
        self._changed = asyncio.Event()

    def _set(self, kind, value=0, burst=0):
        self._mode = (kind, value, burst)
        self._changed.set()
        self._changed = asyncio.Event()

    def blackhole(self):
        self._set('blackhole')

    def delay(self, seconds):
        self._set('delay', seconds)

    def throttle(self, bytes_per_second, burst=65536):
        if bytes_per_second <= 0 or burst <= 0:
            raise ValueError('Rate and burst must be positive')
        self._set('throttle', bytes_per_second, burst)

    def restore(self):
        self._set('normal')

    async def _copy(self, reader, writer, counter):
        clock = asyncio.get_running_loop().time
        mode_seen = None
        tokens = updated = 0
        while data := await reader.read(65536):
            while True:
                changed = self._changed
                kind, value, burst = self._mode
                if kind == 'blackhole':
                    await changed.wait()
                    continue
                if kind == 'delay':
                    wait = value
                elif kind == 'throttle':
                    now = clock()
                    if changed is not mode_seen:
                        tokens, updated = burst, now
                    tokens = min(burst, tokens + (now - updated) * value)
                    wait = max(0, len(data) - tokens) / value
                    tokens, updated = max(0, tokens - len(data)), now + wait
                else:
                    wait = 0
                mode_seen = changed
                if wait > 0:
                    try:
                        await asyncio.wait_for(changed.wait(), wait)
                        continue
                    except TimeoutError:
                        pass
                writer.write(data)
                await writer.drain()
                setattr(self, counter, getattr(self, counter) + len(data))
                break
        writer.write_eof()


class FaultProxy:
    """Loopback TCP proxy for testing application reaction to a degraded SSH connection."""

    def __init__(self, target_port):
        self._target_port = target_port
        self.connections = []
        self._tasks = set()
        self._closing = False

    async def __aenter__(self):
        self._server = await asyncio.start_server(self._serve, '127.0.0.1', 0)
        return self

    async def __aexit__(self, *exc):
        self._closing = True
        self._server.close()
        # wait_closed() also waits for accepted connections. Stop the pumps and close
        # their streams first, including connections with deliberately blocked traffic.
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self._server.wait_closed()

    def get_port(self):
        return self._server.sockets[0].getsockname()[1]

    async def _serve(self, inbound, client):
        task = asyncio.current_task()
        self._tasks.add(task)
        server = None
        try:
            if self._closing:
                return
            connection = FaultConnection()
            self.connections.append(connection)
            outbound, server = await asyncio.open_connection('127.0.0.1', self._target_port)
            try:
                async with asyncio.TaskGroup() as pipes:
                    pipes.create_task(connection._copy(inbound, server, 'sent'))
                    pipes.create_task(connection._copy(outbound, client, 'received'))
            except* OSError:
                # Normally an SSH peer closes both streams; a reset also ends both pumps.
                pass
        except OSError:
            pass
        finally:
            for writer in (client, server):
                if writer is not None:
                    if self._closing:
                        writer.transport.abort()
                    else:
                        writer.close()
            for writer in (client, server):
                if writer is not None:
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()
            self._tasks.discard(task)


class Server(asyncssh.SSHServer):
    def __init__(self, owner, password, client_key):
        self.owner, self.password, self.client_key = owner, password, client_key

    def connection_made(self, conn):
        self.conn = conn
        self.owner.connections.add(conn)

    def connection_lost(self, exc):
        self.owner.connections.discard(self.conn)

    def begin_auth(self, username):
        return self.password is not None or self.client_key is not None

    def password_auth_supported(self):
        return self.password is not None

    def validate_password(self, username, password):
        self.owner.auths.append((username, password))
        return password == self.password

    def public_key_auth_supported(self):
        return self.client_key is not None

    def validate_public_key(self, username, key):
        accepted = self.client_key if isinstance(self.client_key, (list, tuple)) else [self.client_key]
        return not getattr(self.owner, 'reject_client_keys', False) and key in accepted

    def connection_requested(self, host, port, orig_host, orig_port):
        self.owner.forwarded.append(port)
        return True

    def server_requested(self, host, port):
        if hasattr(self.owner, "remote_forwarded"):
            self.owner.remote_forwarded.append((self.conn, port))
        return True


class SSHFixtures:
    async def echo_bytes(self, reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def run_command(self, process, home):
        """Run an exec request with the local /bin/sh, as a server account with `home`.

        `self.exec_delay` (seconds) holds every command back, like a slow server."""
        await asyncio.sleep(getattr(self, 'exec_delay', 0))
        env = {'HOME': str(home), 'PATH': os.environ.get('PATH', '/usr/bin:/bin')}
        # A process group of its own: the shell may stay as a parent of the relay, and
        # stopping the command must stop both, as sshd does when a session ends.
        local = await asyncio.create_subprocess_shell(
            process.command, env=env, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True)
        self.commands.append((process.command, local))

        async def forward(source, target):
            # Output for a channel the client closed is read on and dropped: `wait` returns
            # only once every pipe of the command is closed.
            while data := await source.read(65536):
                with contextlib.suppress(OSError):
                    target.write(data)
                    await target.drain()

        try:
            await process.redirect(stdin=local.stdin)
            # All output reaches the client before the exit status, like sshd sends it: with
            # `redirect` the status could overtake a short output and the client saw none.
            output = asyncio.gather(forward(local.stdout, process.stdout),
                                    forward(local.stderr, process.stderr))
            # A channel the client closes ends the command, like sshd closing its pipes; a
            # forward blocked on the full channel window would not notice it otherwise.
            closed = asyncio.ensure_future(process.channel.wait_closed())
            await asyncio.wait({output, closed}, return_when=asyncio.FIRST_COMPLETED)
            if not output.done():
                kill_group(local)
                local.stdin.close()
                await output
                return
            closed.cancel()
            process.exit(await local.wait())
        finally:
            if local.returncode is None:
                kill_group(local)
                await local.wait()

    async def server(self, *, port=0, key=None, password=None, client_key=None, shell_home=None):
        """`shell_home` lets the server run commands; otherwise sessions are refused."""
        extra = {}
        if shell_home is not None:
            if not hasattr(self, 'commands'):
                self.commands = []
            extra = {'encoding': None,
                     'process_factory': lambda process: self.run_command(process, shell_home)}
        server = await asyncssh.listen(
            '127.0.0.1', port, config=None,
            server_factory=lambda: Server(self, password, client_key),
            server_host_keys=[key or asyncssh.generate_private_key('ssh-ed25519')],
            **extra,
        )
        self.servers.append(server)
        return server

    def tunnel(self, server, **kw):
        """A tunnel on port 0: the system chooses its listening port when it starts, so no other
        process can take that port first. The chosen port is in the tunnel's runtime state,
        and `wait` copies it into `port` (requires `KROT_TEST_EPHEMERAL_PORTS=1`)."""
        return Tunnel(name='test', server=Endpoint(host='127.0.0.1', port=server.get_port(), user='test'),
                      port=0, target='127.0.0.1', target_port=self.echo_port,
                      reconnect=False, **kw)

    async def exchange(self, port, *, socks=False):
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        try:
            if socks:
                writer.write(b'\x05\x01\x00')
                await writer.drain()
                self.assertEqual(await reader.readexactly(2), b'\x05\x00')
                writer.write(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + self.echo_port.to_bytes(2, 'big'))
                await writer.drain()
                answer = await reader.readexactly(10)
                self.assertEqual(answer[:2], b'\x05\x00')
            payload = b'KROT actual forwarding\x00\xff' * 100
            writer.write(payload)
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(len(payload)), 3), payload)
        finally:
            writer.close()
            await writer.wait_closed()

    async def assert_closed(self, port):
        # Remote teardown completes after SSH disconnect reaches the test server. Only a
        # probe that connects counts against CLOSE_TIMEOUT: Windows takes about 2 seconds
        # to refuse a connection to a closed loopback port.
        deadline = time.monotonic() + CLOSE_TIMEOUT
        while True:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection('127.0.0.1', port),
                                                   PROBE_TIMEOUT)
            except TimeoutError:
                # TimeoutError is an OSError, but an unanswered probe is not a refusal.
                self.fail(f'Probe to port {port} timed out: the listener may still be open')
            except OSError:
                return
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
            if time.monotonic() >= deadline:
                self.fail(f'Listener on port {port} is still open')
            await asyncio.sleep(.025)
