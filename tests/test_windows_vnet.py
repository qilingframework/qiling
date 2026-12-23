#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

import sys
import unittest

sys.path.append("..")

from qiling.os.windows.vnet import CONNECT_TIMEOUT_NS, SOCK_DGRAM, SOCK_STREAM, AF_INET, NetError, Network, Server


class VNetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.net = Network(lambda: ['192.168.1.50'])
        self.spent = []
        self.net.spend = self.spent.append

    def stream(self):
        return self.net.create(AF_INET, SOCK_STREAM, 6)

    def datagram(self):
        return self.net.create(AF_INET, SOCK_DGRAM, 17)

    def pair(self, address='127.0.0.1', port=8080):
        listener = self.stream()
        self.net.bind(listener, address, port)
        self.net.listen(listener, 5)

        client = self.stream()
        self.net.connect(client, address, port)

        return client, self.net.accept(listener), listener

    def code(self, function, *args) -> str:
        with self.assertRaises(NetError) as raised:
            function(*args)

        return raised.exception.code

    def test_two_sockets_of_the_process_talk_over_the_loopback(self):
        client, server, _ = self.pair()

        self.assertEqual(self.net.send(client, b'ping'), 4)
        self.assertEqual(self.net.receive(server, 100)[0], b'ping')

        self.net.send(server, b'pong!')
        self.assertEqual(self.net.receive(client, 3)[0], b'pon')
        self.assertEqual(self.net.receive(client, 100)[0], b'g!')

        self.assertEqual(client.remote, ('127.0.0.1', 8080))
        self.assertEqual(server.remote, client.local)
        self.assertNotEqual(client.local[1], 8080)

    def test_reading_nothing_waits_and_the_end_of_the_stream_is_an_empty_read(self):
        client, server, _ = self.pair()

        self.assertEqual(self.code(self.net.receive, client, 10), 'wouldblock')

        self.net.send(server, b'last')
        self.net.close(server)

        self.assertEqual(self.net.receive(client, 10)[0], b'last')
        self.assertEqual(self.net.receive(client, 10)[0], b'')
        self.assertTrue(client.readable())

    def test_shutting_down_the_writing_ends_the_stream_for_the_other_side(self):
        client, server, _ = self.pair()

        self.net.shutdown(client, 1)

        self.assertEqual(self.net.receive(server, 10)[0], b'')
        self.assertEqual(self.code(self.net.send, client, b'x'), 'shutdown')

    def test_a_peek_leaves_what_it_reads(self):
        client, server, _ = self.pair()
        self.net.send(client, b'abc')

        self.assertEqual(self.net.receive(server, 10, peek=True)[0], b'abc')
        self.assertEqual(self.net.receive(server, 10)[0], b'abc')

    def test_the_machines_own_addresses_are_local_and_nobody_listening_refuses(self):
        for address in ('127.0.0.1', '127.9.9.9', '192.168.1.50'):
            self.assertEqual(self.code(self.net.connect, self.stream(), address, 9), 'refused', address)

        self.assertEqual(self.spent, [])

    def test_any_other_address_does_not_answer_and_the_time_it_takes_is_spent_on_the_clock(self):
        self.assertEqual(self.code(self.net.connect, self.stream(), '10.1.2.3', 80), 'timeout')
        self.assertEqual(self.spent, [CONNECT_TIMEOUT_NS])

        # what was tried is told
        self.assertEqual([(event['kind'], event['address'], event['port']) for event in self.net.events], [('connect', '10.1.2.3', 80)])

    def test_a_server_that_is_made_up_greets_answers_and_is_told_of_the_end(self):
        seen = []

        class Echo(Server):
            def connected(self, connection):
                return b'hello'

            def received(self, connection, data):
                seen.append(data)

                return data.upper()

            def closed(self, connection):
                seen.append('closed')

        self.net.add_server('203.0.113.7', 25, Echo())

        client = self.stream()
        self.net.connect(client, '203.0.113.7', 25)

        self.assertEqual(self.net.receive(client, 100)[0], b'hello')
        self.net.send(client, b'ehlo me')
        self.assertEqual(self.net.receive(client, 100)[0], b'EHLO ME')

        self.net.close(client)
        self.assertEqual(seen, [b'ehlo me', 'closed'])
        self.assertEqual([event['data'] for event in self.net.events if event['kind'] == 'send'], [b'ehlo me'])

    def test_a_function_is_a_server_and_the_wildcard_server_answers_any_address(self):
        self.net.add_server('0.0.0.0', 80, lambda data: b'HTTP/1.0 200 OK\r\n\r\n')

        client = self.stream()
        self.net.connect(client, '198.51.100.1', 80)
        self.net.send(client, b'GET / HTTP/1.0\r\n\r\n')

        self.assertTrue(self.net.receive(client, 100)[0].startswith(b'HTTP/1.0 200'))

    def test_ports_in_use_and_addresses_that_are_not_the_machines_are_refused(self):
        first = self.stream()
        self.net.bind(first, '0.0.0.0', 5000)

        self.assertEqual(self.code(self.net.bind, self.stream(), '127.0.0.1', 5000), 'addrinuse')
        self.assertEqual(self.code(self.net.bind, self.stream(), '8.8.8.8', 0), 'addrnotavail')

        # a datagram socket has its own ports
        self.net.bind(self.datagram(), '0.0.0.0', 5000)

        # the port is free again once the socket closed
        self.net.close(first)
        self.net.bind(self.stream(), '127.0.0.1', 5000)

    def test_a_port_that_is_not_given_is_one_that_is_free(self):
        first, second = self.stream(), self.stream()

        self.net.bind(first, '127.0.0.1', 0)
        self.net.bind(second, '127.0.0.1', 0)

        self.assertGreaterEqual(first.local[1], 49152)
        self.assertNotEqual(first.local[1], second.local[1])

    def test_the_backlog_is_limited_and_closing_a_listener_resets_what_waited(self):
        listener = self.stream()
        self.net.bind(listener, '127.0.0.1', 7000)
        self.net.listen(listener, 1)

        waiting = self.stream()
        self.net.connect(waiting, '127.0.0.1', 7000)
        self.assertEqual(self.code(self.net.connect, self.stream(), '127.0.0.1', 7000), 'refused')

        self.assertEqual(self.code(self.net.accept, self.stream()), 'inval')
        self.net.close(listener)
        self.assertTrue(waiting.peer_closed)

    def test_datagrams_go_between_sockets_and_to_servers_and_are_lost_otherwise(self):
        receiver, sender = self.datagram(), self.datagram()
        self.net.bind(receiver, '0.0.0.0', 5353)

        self.net.send(sender, b'one', ('127.0.0.1', 5353))
        data, source, truncated = self.net.receive(receiver, 100)

        self.assertEqual((data, source[0], truncated), (b'one', '127.0.0.1', False))
        self.assertEqual(source[1], sender.local[1])

        # a datagram that does not fit is cut, and says so
        self.net.send(sender, b'0123456789', ('127.0.0.1', 5353))
        self.assertEqual(self.net.receive(receiver, 4), (b'0123', ('127.0.0.1', sender.local[1]), True))

        # nobody there: nothing happens
        self.assertEqual(self.net.send(sender, b'lost', ('10.9.9.9', 53)), 4)
        self.assertEqual(self.code(self.net.receive, sender, 10), 'wouldblock')

        self.net.add_server('10.9.9.9', 53, lambda data: b'answer')
        self.net.send(sender, b'query', ('10.9.9.9', 53))
        self.assertEqual(self.net.receive(sender, 10)[:2], (b'answer', ('10.9.9.9', 53)))

    def test_a_connected_datagram_socket_sends_to_its_peer(self):
        receiver, sender = self.datagram(), self.datagram()
        self.net.bind(receiver, '127.0.0.1', 6000)
        self.net.connect(sender, '127.0.0.1', 6000)

        self.net.send(sender, b'hi')
        self.assertEqual(self.net.receive(receiver, 10)[0], b'hi')

    def test_only_streams_and_datagrams_of_ipv4_exist(self):
        self.assertEqual(self.code(self.net.create, 23, SOCK_STREAM, 6), 'notsupported')
        self.assertEqual(self.code(self.net.create, AF_INET, 3, 1), 'notsupported')

    def test_a_stream_that_is_not_connected_cannot_send_or_receive(self):
        sock = self.stream()

        self.assertEqual(self.code(self.net.send, sock, b'x'), 'notconn')
        self.assertEqual(self.code(self.net.receive, sock, 1), 'notconn')


if __name__ == "__main__":
    unittest.main()
