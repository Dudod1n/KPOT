"""Checks for the independent integration-test fixtures and IPC boundary."""
import asyncio
from dataclasses import asdict
import hmac
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

import ssh_support
from ssh_support import (Client, Config, Endpoint, SSHFixtures, Store, Tunnel, _handshake, _metadata,
                         _receive_line, endpoint_path)


class FixtureTests(unittest.TestCase):
    def test_configuration_round_trip_preserves_nested_endpoints(self):
        config = Config(tunnels=[Tunnel(
            name='test', server=Endpoint(host='127.0.0.1', user='test'),
            jumps=[Endpoint(host='127.0.0.2', user='jump')])])
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'config.json')
            store.save(config)
            self.assertEqual(json.loads(store.path.read_text())['version'], 1)
            self.assertEqual(asdict(store.load()), asdict(config))

    def test_invalid_metadata_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'endpoint.json'
            valid = json.dumps({'port': 1234, 'token': 'a' * 64})
            path.write_text(valid.ljust(4096))
            self.assertEqual(_metadata(path), {'port': 1234, 'token': 'a' * 64})
            for data in (json.dumps({'port': True, 'token': 'a' * 64}),
                         json.dumps({'port': 1234, 'token': 'invalid'}),
                         json.dumps({'port': 1234, 'token': 'a' * 64, 'extra': 1}),
                         valid.ljust(4097)):
                with self.subTest(data=data[:80]):
                    path.write_text(data)
                    with self.assertRaisesRegex(ValueError, 'Некорректный адрес'):
                        _metadata(path)

    def test_response_frames_require_newline_and_respect_size_limit(self):
        for chunks, expected in (([b'123', b'\n'], b'123\n'),
                                 ([b'12345'], None), ([b'123', b''], None)):
            with self.subTest(chunks=chunks):
                connection = Mock()
                connection.recv.side_effect = chunks
                if expected is None:
                    with self.assertRaises(ValueError):
                        _receive_line(connection, time.monotonic() + 1, 4)
                else:
                    self.assertEqual(_receive_line(connection, time.monotonic() + 1, 4), expected)

    def test_handshake_rejects_malformed_proof(self):
        for reply in (b'[]\n', b'{"proof": 1}\n', '{"proof": "\u00e9"}\n'.encode(),
                      b'{"proof": "' + b'0' * 64 + b'", "extra": 1}\n', b'{"proof": "' + b'0' * 64 + b'"}\n'):
            with self.subTest(reply=reply):
                connection = Mock()
                connection.recv.side_effect = [reply]
                with self.assertRaisesRegex(ValueError, 'Не удалось подтвердить'):
                    _handshake(connection, 'a' * 64, time.monotonic() + 1)


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, trusted, response):
        received = []
        finished = asyncio.Event()

        async def serve(reader, writer):
            try:
                nonce = json.loads(await reader.readline())
                received.append(nonce)
                proof = hmac.digest(b'a' * 64, nonce['nonce'].encode(), 'sha256').hex()
                writer.write(json.dumps({'proof': proof if trusted else '0' * 64}).encode() + b'\n')
                await writer.drain()
                raw = await reader.readline()
                if raw:
                    received.append(json.loads(raw))
                    writer.write(json.dumps(response).encode() + b'\n')
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                finished.set()

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'config.json')
            async with await asyncio.start_server(serve, '127.0.0.1', 0) as server:
                endpoint_path(store.path).write_text(json.dumps({
                    'port': server.sockets[0].getsockname()[1], 'token': 'a' * 64}))
                try:
                    result = await asyncio.to_thread(Client(store.path).request, 'snapshot')
                except ValueError as error:
                    result = error
                await asyncio.wait_for(finished.wait(), 3)
        return result, received

    async def test_unverified_server_never_receives_token(self):
        result, received = await self.exchange(False, None)
        self.assertIsInstance(result, ValueError)
        self.assertEqual(len(received), 1)
        self.assertEqual(set(received[0]), {'nonce'})

    async def test_authenticated_response_and_errors(self):
        invalid = ValueError('Некорректный ответ фонового процесса.')
        for response, expected in (({'ok': True, 'value': {'version': 1}}, {'version': 1}),
                                   ({'ok': False, 'error': 'rejected'}, ValueError('rejected')),
                                   ({'ok': True, 'value': None, 'extra': 1}, invalid)):
            with self.subTest(response=response):
                result, received = await self.exchange(True, response)
                self.assertEqual(received[1], {'token': 'a' * 64, 'command': 'snapshot', 'payload': None})
                if isinstance(expected, ValueError):
                    self.assertIsInstance(result, ValueError)
                    self.assertEqual(str(result), str(expected))
                else:
                    self.assertEqual(result, expected)


class ListenerTests(unittest.IsolatedAsyncioTestCase):
    assert_closed = SSHFixtures.assert_closed

    async def close_connection(self, reader, writer):
        self.connected.set()
        writer.close()
        await writer.wait_closed()

    async def test_listener_close_can_finish_after_the_first_probe(self):
        self.connected = asyncio.Event()
        server = await asyncio.start_server(self.close_connection, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]

        async def stop_after_probe():
            await self.connected.wait()
            server.close()
            await server.wait_closed()

        stopping = asyncio.create_task(stop_after_probe())
        try:
            await self.assert_closed(port)
            await stopping
        finally:
            server.close()
            await server.wait_closed()
            stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)

    async def test_persistent_listener_is_rejected(self):
        self.connected = asyncio.Event()
        async with await asyncio.start_server(self.close_connection, '127.0.0.1', 0) as server:
            with self.assertRaisesRegex(AssertionError, 'still open'):
                await self.assert_closed(server.sockets[0].getsockname()[1])

    async def test_slow_refusal_does_not_count_against_the_deadline(self):
        async def connect(host, port):
            calls.append(port)
            if len(calls) == 1:
                return Mock(), Mock(wait_closed=AsyncMock())
            await asyncio.sleep(.2)
            raise ConnectionRefusedError
        calls = []
        with (patch.object(ssh_support, 'CLOSE_TIMEOUT', .1),
              patch.object(ssh_support.asyncio, 'open_connection', connect)):
            await self.assert_closed(1)
        self.assertEqual(len(calls), 2)

    async def test_unanswered_probe_is_rejected(self):
        async def connect(host, port):
            await asyncio.sleep(10)
        with (patch.object(ssh_support, 'PROBE_TIMEOUT', .05),
              patch.object(ssh_support.asyncio, 'open_connection', connect),
              self.assertRaisesRegex(AssertionError, 'timed out')):
            await self.assert_closed(1)


if __name__ == '__main__':
    unittest.main()


class FaultProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_blackhole_is_per_connection_and_restore_does_not_close_it(self):
        async def echo(reader, writer):
            try:
                while data := await reader.read(1024):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(echo, '127.0.0.1', 0)
        async with server, ssh_support.FaultProxy(server.sockets[0].getsockname()[1]) as proxy:
            first_reader, first_writer = await asyncio.open_connection('127.0.0.1', proxy.get_port())
            second_reader, second_writer = await asyncio.open_connection('127.0.0.1', proxy.get_port())
            try:
                async def exchange(reader, writer, message):
                    writer.write(message)
                    await writer.drain()
                    return await asyncio.wait_for(reader.readexactly(len(message)), 2)

                self.assertEqual(await exchange(first_reader, first_writer, b'first'), b'first')
                self.assertEqual(await exchange(second_reader, second_writer, b'second'), b'second')
                first, second = proxy.connections
                first.blackhole()
                first_writer.write(b'holding')
                await first_writer.drain()
                with self.assertRaises(TimeoutError):
                    await asyncio.wait_for(first_reader.read(1), .05)
                self.assertEqual(await exchange(second_reader, second_writer, b'working'), b'working')
                self.assertEqual((first.sent, second.sent), (5, 13))
                first.restore()
                self.assertEqual(await asyncio.wait_for(first_reader.readexactly(7), 2), b'holding')
                self.assertEqual((first.sent, first.received), (12, 12))
            finally:
                for writer in (first_writer, second_writer):
                    writer.close()
                    await writer.wait_closed()

    async def test_close_releases_an_open_connection(self):
        async def hold(reader, writer):
            try:
                writer.write(b'ready')
                await writer.drain()
                await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(hold, '127.0.0.1', 0)
        writer = None
        try:
            async with asyncio.timeout(2):
                async with ssh_support.FaultProxy(server.sockets[0].getsockname()[1]) as proxy:
                    reader, writer = await asyncio.open_connection('127.0.0.1', proxy.get_port())
                    self.assertEqual(await reader.readexactly(5), b'ready')
                    proxy.connections[0].blackhole()
                self.assertEqual(await reader.read(1), b'')
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()
            server.close()
            await server.wait_closed()
