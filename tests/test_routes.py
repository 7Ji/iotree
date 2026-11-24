"""Read-only route observations and compact interface rows."""
import errno
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import iotree as io
from tests.test_dependencies import network_capture


def attr(kind, data):
    length = len(data) + 4
    return struct.pack('=HH', length, kind) + data + bytes((-length) % 4)


def integer(kind, number):
    return attr(kind, struct.pack('=I', number))


def route_body(family=socket.AF_INET, destination=None, gateway=None, source=None,
               index=7, prefix=0, table=254, protocol=4, scope=0, flags=0, extra=b''):
    body = struct.pack('=BBBBBBBBI', family, prefix, 0, 0, table, protocol, scope, 1, flags)
    for kind, address in [(1, destination), (5, gateway), (7, source)]:
        if address:
            body += attr(kind, socket.inet_pton(family, address))
    return body + (integer(4, index) if index else b'') + extra


def route(**kwargs):
    return io.decode_route(route_body(**kwargs))[0][1]


class RouteTests(unittest.TestCase):
    def test_route_dump_attaches_ipv4_ipv6_and_excludes_local_and_cache(self):
        def message(body, kind=24):
            return struct.pack('=IHHII', len(body) + 16, kind, 2, 1, 0) + body
        bodies = [route_body(gateway='192.0.2.1'),
                  route_body(destination='192.0.2.0', prefix=24, source='192.0.2.5', protocol=2, scope=253),
                  route_body(family=socket.AF_INET6, destination='2001:db8::', prefix=64, index=8),
                  route_body(table=255), route_body(flags=0x200)]
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [b''.join(message(b) for b in bodies), message(b'', 3)]
        with patch.object(io.socket, 'socket', return_value=connection):
            result = io.interface_routes()
        self.assertEqual(set(result), {7, 8})
        self.assertEqual(len(result[7]), 2)
        self.assertEqual(result[8][0]['destination'], '2001:db8::/64')
        connection.send.assert_called_once_with(struct.pack('=IHHII', 28, 26, 0x301, 1, 0) + bytes(12))
        connection.settimeout.assert_called_once_with(3)

    def test_multipath_table_metric_and_linkdown(self):
        def hop(index, gateway, hops=0, flags=0):
            attributes = attr(5, socket.inet_pton(socket.AF_INET, gateway))
            return struct.pack('=HBBi', len(attributes) + 8, flags, hops, index) + attributes
        body = route_body(index=None, table=0, extra=integer(15, 1000) + integer(6, 50) +
                          attr(9, hop(7, '192.0.2.1') + hop(8, '198.51.100.1', hops=2, flags=16)))
        pairs = io.decode_route(body)
        self.assertEqual([index for index, _ in pairs], [7, 8])
        record = {'attributes': {'routes': io.fact(json.dumps([pairs[1][1]]))}}
        self.assertEqual(io.network_route_lines(record),
                         ['default via 198.51.100.1 table 1000 proto static metric 50 weight 3 linkdown'])
        via = route(extra=attr(18, struct.pack('=H', socket.AF_INET6) + socket.inet_pton(socket.AF_INET6, 'fe80::1')))
        item = io.fact(json.dumps([via]))
        io.validate_routes(item)
        self.assertEqual(io.network_route_lines({'attributes': {'routes': item}}),
                         ['default via inet6 fe80::1 proto static'])

    def test_sorted_deduplicated_route_lines_and_validation(self):
        default = route(gateway='192.0.2.1', extra=integer(6, 100))
        connected = route(destination='192.0.2.0', prefix=24, source='192.0.2.5', protocol=2, scope=253)
        ipv6 = route(family=socket.AF_INET6, gateway='fe80::1', protocol=9, extra=attr(20, b'\x00'))
        item = io.fact(json.dumps([ipv6, connected, default, connected]), sources=['netlink/route/routes/eth0'])
        io.validate_routes(item)
        self.assertEqual(io.network_route_lines({'attributes': {'routes': item}}),
                         ['default via 192.0.2.1 proto static metric 100',
                          '192.0.2.0/24 proto kernel scope link src 192.0.2.5',
                          'default via fe80::1 proto ra pref medium'])
        priority = io.fact(json.dumps([default, dict(default, metric=20)]))
        self.assertEqual(io.network_route_lines({'attributes': {'routes': priority}}),
                         ['default via 192.0.2.1 proto static metric 20',
                          'default via 192.0.2.1 proto static metric 100'])
        for bad in [dict(connected, family=6), dict(default, metric=True),
                    dict(default, destination='not a prefix'), dict(default, extra='field')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                io.validate_routes(io.fact(json.dumps([bad])))
        self.assertEqual(io.network_route_lines({'attributes': {'routes': io.unavailable('permission_denied')}}), [])

    def test_interrupted_dump_preserves_failure(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.return_value = struct.pack('=IHHIIi', 20, 3, 4, 1, 0, 0)
        with patch.object(io.socket, 'socket', return_value=connection), self.assertRaises(OSError) as raised:
            io.interface_routes()
        self.assertEqual(raised.exception.errno, errno.EINTR)
        with self.assertRaises((ValueError, struct.error)):
            io.decode_route(route_body(extra=attr(9, b'\x01')))

    def test_collection_matches_interface_index_and_preserves_query_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices').mkdir()
            device = root / 'class/net/eth0'
            device.mkdir(parents=True)
            (device / 'ifindex').write_text('7')
            (device / 'type').write_text('1')
            with patch.object(io, 'interface_routes', side_effect=AssertionError('live route query')):
                io.collect(directory)
            for outcome in ({7: [route(gateway='192.0.2.1')], 8: [route(index=8)]},
                            PermissionError(errno.EACCES, 'denied')):
                with patch.object(io, 'discover_sysfs_mount', return_value=directory), \
                        patch.object(io, 'route_links', return_value={}), \
                        patch.object(io, 'lvm_report', return_value=io.unavailable()), \
                        patch.object(io, 'interface_routes', side_effect=outcome if isinstance(outcome, Exception) else None,
                                     return_value=outcome):
                    data = io.collect()
                io.validate_capture(data)
                item = data['facts']['records'][0]['attributes']['routes']
                if isinstance(outcome, Exception):
                    self.assertEqual(item['status'], 'permission_denied')
                    self.assertIn(item, data['facts']['errors'])
                else:
                    self.assertEqual(json.loads(item['value']), outcome[7])

    @unittest.skipUnless(shutil.which('node'), 'optional offline UI check requires Node.js')
    def test_routes_are_available_in_details_without_affecting_graph_layout(self):
        data = network_capture()
        baseline = io.diagram_layout(io.build_topology(data))
        vlan = next(r for r in data['facts']['records'] if r['name'] == 'br0.66')
        routes = [route(destination='198.51.100.0', prefix=24, protocol=2, scope=253)]
        vlan['attributes']['routes'] = io.fact(json.dumps(routes), sources=['netlink/route/routes/br0.66'])
        io.validate_capture(data)
        view = io.build_topology(data)
        node = next(n for n in view['nodes'] if n['name'] == 'br0.66')
        self.assertEqual(node['routes'], ['198.51.100.0/24 proto kernel scope link'])
        self.assertEqual(io.diagram_layout(view), baseline)
        document = io.render_html(view)
        svg = ET.fromstring(re.search(r'<svg.*?</svg>', document, re.S)[0])
        element = next(e for e in svg.iter() if e.get('data-node-id') == node['id'])
        self.assertFalse(any(e.get('class') in ('toggle', 'route-rows', 'route-summary') for e in element))
        payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
        checks = r"""
const node=data.nodes.find(n=>n.name==='br0.66');showDetails(node.id);
const details=JSON.parse(document.getElementById('inspector-data').textContent);
assert.equal(details.observations.attributes.routes.status,'known');
assert.equal(details.routes[0],'198.51.100.0/24 proto kernel scope link');
"""
        result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                input=json.dumps(dict(data=payload, script=io.JS, graphChecks=checks)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
