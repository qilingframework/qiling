#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import socket
import sys
import threading
import unittest

sys.path.append("..")

from qiling.exception import QlErrorBase
from qiling.os.windows.netforward import Forwarder
from qiling.os.windows.vnet import AF_INET, SOCK_DGRAM, SOCK_STREAM, NetError, Network


class ForwarderRulesTest(unittest.TestCase):
    def test_nothing_is_allowed_without_rules(self):
        self.assertIsNone(Forwarder.parse(''))
        self.assertIsNone(Forwarder.parse(' , '))

    def test_a_rule_names_the_protocol_the_network_and_the_port_and_each_may_be_left_out(self):
        forwarder = Forwarder.parse('tcp:203.0.113.7:80, udp:198.51.100.0/24:53, 10.0.0.5')

        self.assertTrue(forwarder.allows('203.0.113.7', 80, 'tcp'))
        self.assertFalse(forwarder.allows('203.0.113.7', 80, 'udp'))
        self.assertFalse(forwarder.allows('203.0.113.7', 81, 'tcp'))
        self.assertFalse(forwarder.allows('203.0.113.8', 80, 'tcp'))

        self.assertTrue(forwarder.allows('198.51.100.200', 53, 'udp'))
        self.assertFalse(forwarder.allows('198.51.100.200', 54, 'udp'))

        for protocol in ('tcp', 'udp'):
            self.assertTrue(forwarder.allows('10.0.0.5', 12345, protocol))

        self.assertFalse(forwarder.allows('10.0.0.6', 12345, 'tcp'))

    def test_a_rule_that_is_not_valid_is_an_error_that_says_which(self):
        for bad in ('example.com:80', 'tcp:1.2.3.4:0', 'tcp:1.2.3.4:70000', '1.2.3.4/40', '1.2.3.999', 'ftp:1.2.3.4'):
            with self.assertRaisesRegex(QlErrorBase, 'network_allow'):
                Forwarder.parse(bad)

    def test_everything_has_to_be_written_out(self):
        self.assertTrue(Forwarder.parse('0.0.0.0/0').allows('8.8.8.8', 443, 'tcp'))


class ForwardingTest(unittest.TestCase):
    """The host is the machine of the test: a server on its loopback, which a rule allows"""

    def setUp(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        self.addCleanup(self.server.close)

        self.warnings = []
        self.net = Network(lambda: ['192.168.1.50'])
        self.net.forwarder = Forwarder.parse(f'tcp:127.0.0.1:{self.port}, udp:127.0.0.1', self.warnings.append)
        self.addCleanup(lambda: [self.net.close(sock) for sock in list(self.net.sockets)])

    def serve(self, reply: bytes = b'') -> list:
        received = []

        def run() -> None:
            connection, _ = self.server.accept()

            with connection:
                connection.settimeout(5)
                received.append(connection.recv(100))

                if reply:
                    connection.sendall(reply)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)

        return received

    def test_a_connection_that_a_rule_allows_is_made_by_the_host_and_is_logged(self):
        received = self.serve(b'from the host')
        client = self.net.create(AF_INET, SOCK_STREAM, 6)

        self.net.connect(client, '127.0.0.1', self.port)
        self.net.send(client, b'hello host')

        self.assertTrue(self.net.wait(5))
        self.assertEqual(self.net.receive(client, 100)[0], b'from the host')
        self.assertEqual(received, [b'hello host'])

        self.assertEqual(len(self.warnings), 1)
        self.assertIn(f'127.0.0.1:{self.port}', self.warnings[0])
        self.assertTrue(self.net.events[0]['forwarded'])

    def test_the_end_of_the_host_s_connection_is_the_end_of_the_stream(self):
        self.serve()
        client = self.net.create(AF_INET, SOCK_STREAM, 6)

        self.net.connect(client, '127.0.0.1', self.port)
        self.net.send(client, b'bye')

        self.assertTrue(self.net.wait(5))
        self.assertEqual(self.net.receive(client, 100)[0], b'')

    def test_a_destination_that_no_rule_allows_does_not_leave_the_emulator(self):
        # the same address, another port: the made-up network answers
        client = self.net.create(AF_INET, SOCK_STREAM, 6)

        with self.assertRaises(NetError) as raised:
            self.net.connect(client, '127.0.0.1', self.port + 1 if self.port < 65535 else self.port - 1)

        self.assertEqual(raised.exception.code, 'refused')
        self.assertEqual(self.warnings, [])
        self.assertNotIn('forwarded', self.net.events[0])

    def test_a_made_up_server_comes_before_the_host(self):
        self.net.add_server('127.0.0.1', self.port, lambda data: b'made up')
        client = self.net.create(AF_INET, SOCK_STREAM, 6)

        self.net.connect(client, '127.0.0.1', self.port)
        self.net.send(client, b'x')

        self.assertEqual(self.net.receive(client, 10)[0], b'made up')
        self.assertEqual(self.warnings, [])

    def test_the_host_refusing_is_refusing(self):
        closed = socket.socket()
        closed.bind(('127.0.0.1', 0))
        port = closed.getsockname()[1]
        closed.close()

        self.net.forwarder = Forwarder.parse(f'tcp:127.0.0.1:{port}')

        with self.assertRaises(NetError) as raised:
            self.net.connect(self.net.create(AF_INET, SOCK_STREAM, 6), '127.0.0.1', port)

        self.assertEqual(raised.exception.code, 'refused')

    def test_datagrams_to_an_allowed_destination_go_to_the_host_and_its_answer_comes_back(self):
        host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        host.bind(('127.0.0.1', 0))
        host.settimeout(5)
        self.addCleanup(host.close)
        port = host.getsockname()[1]

        client = self.net.create(AF_INET, SOCK_DGRAM, 17)
        self.net.send(client, b'query', ('127.0.0.1', port))

        data, source = host.recvfrom(100)
        self.assertEqual(data, b'query')
        host.sendto(b'answer', source)

        self.assertTrue(self.net.wait(5))
        self.assertEqual(self.net.receive(client, 100)[:2], (b'answer', ('127.0.0.1', port)))
        self.assertEqual(len(self.warnings), 1)

    def test_closing_the_socket_closes_the_hosts(self):
        self.serve()
        client = self.net.create(AF_INET, SOCK_STREAM, 6)
        self.net.connect(client, '127.0.0.1', self.port)
        host = client.host

        self.net.close(client)

        self.assertIsNone(client.host)
        self.assertEqual(host.fileno(), -1)


if __name__ == "__main__":
    unittest.main()
