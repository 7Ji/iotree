"""Kernel TUN/TAP identity and veth namespace peers."""
import base64
import errno
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import iotree as io
from tests.test_core import capture
from tests.test_dependencies import network_capture, observed, link
from tests import netlink_attr as attr


def veth(name='vb0', index='6', peer='2', namespace='nsid 0'):
    return observed('net', name, 'devices/virtual/net/' + name, net_kind='veth',
                    ifindex=index, iflink=peer, peer_netnsid='0', peer_namespace=namespace,
                    operstate='up', address='02:00:00:00:00:01')


def link_replies(records, namespace=None):
    bodies = []
    for record in records:
        vals = {key: io.value(item) for key, item in record['attributes'].items()}
        body = struct.pack('=BBHiII', 0, 0, 1, int(vals['ifindex']), 0, 0)
        body += attr(3, record['name'].encode() + bytes(1))
        body += attr(5, struct.pack('=I', int(vals['iflink'])))
        body += attr(18, attr(1, b'veth\0'))
        body += attr(16, bytes([6 if vals.get('operstate') == 'up' else 2]))
        if 'address' in vals:
            body += attr(1, bytes.fromhex(vals['address'].replace(':', '')))
        if namespace is not None:
            body += attr(37, struct.pack('=i', namespace))
        bodies.append(base64.b64encode(body).decode('ascii'))
    return io.message_fact(bodies, 'netlink/route/links')


def name_reply(namespace):
    return io.message_fact([base64.b64encode(bytes(4) + attr(1, struct.pack('=i', namespace))).decode('ascii')],
                           'netlink/route/namespace-names/blue')


class PeerTests(unittest.TestCase):
    def test_tun_flags_and_netlink_type_give_exact_titles(self):
        for flag, title in [('0x5002', 'TAP'), ('0x1001', 'TUN'), ('bad', 'TUN/TAP')]:
            node = dict(kind='software_network', software=True, observations=observed(
                'net', 'arbitrary-name', 'devices/virtual/net/arbitrary-name', net_kind='tun', tun_flags=flag))
            self.assertEqual(io.device_type(node)[0], title)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices').mkdir()
            node = root / 'class/net/arbitrary-name'
            node.mkdir(parents=True)
            (node / 'tun_flags').write_text('0x5002')
            data = io.collect(directory)
        record = data['facts']['records'][0]
        self.assertEqual(io.value(record['attributes']['tun_flags']), '0x5002')
        self.assertNotIn('net_kind', record['attributes'])
        info = attr(1, b'tun\0') + attr(2, attr(3, b'\x02'))
        body = struct.pack('=BBHiII', 0, 0, 1, 7, 0, 0) + attr(3, b'vnet0\0') + attr(18, info)
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [struct.pack('=IHHII', len(body) + 16, 16, 2, 1, 0) + body,
                                       struct.pack('=IHHII', 16, 3, 2, 1, 0)]
        with patch.object(io.socket, 'socket', return_value=connection):
            result = io.route_links(0)
        self.assertEqual(io.link_data(io.message_fact(result, 'netlink/route/links'))['vnet0']['tun_type'], '2')
        self.assertEqual(connection.send.call_args[0][0][-8:], struct.pack('=HHi', 8, 46, 0))

    def test_named_namespace_id_lookup_uses_existing_handle(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        body = bytes(4) + attr(1, struct.pack('=i', 3))
        connection.recv.return_value = struct.pack('=IHHII', len(body) + 16, 88, 0, 1, 0) + body
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'blue'
            path.write_bytes(b'')
            errors = []
            with patch.object(io.socket, 'socket', return_value=connection):
                self.assertEqual(io.namespace_names(errors, directory), {'blue': name_reply(3)})
            self.assertEqual(errors, [])
        self.assertEqual(struct.unpack_from('=H', connection.send.call_args[0][0], 4)[0], 90)

    def test_namespace_dump_is_shared_and_failure_keeps_unknown_peer_fields(self):
        records = [veth(), veth('vb1', '8', '7')]
        peers = [veth('host0', '2', '6'), veth('host1', '7', '8')]
        peers[0]['attributes']['address'] = io.fact('02:00:00:00:00:02')
        peers[1]['attributes']['operstate'] = io.fact('down')
        links = link_replies(records, namespace=0)
        errors = []
        with patch.object(io, 'namespace_names', return_value={'blue': name_reply(0)}), \
                patch.object(io, 'route_links', return_value=link_replies(peers)['value']) as query:
            dumps, names = io.collect_veth_peers(links, errors)
        io.interpret_links(records, {'link_dump': links, 'peer_dumps': dumps, 'namespace_replies': names})
        query.assert_called_once_with(0)
        self.assertEqual(errors, [])
        self.assertEqual(io.value(records[0]['attributes']['peer_name']), 'host0')
        self.assertEqual(io.value(records[1]['attributes']['peer_state']), 'down')
        self.assertEqual(io.value(records[0]['attributes']['peer_namespace']), 'blue (nsid 0)')
        records = [veth(), veth('vb1', '8', '7')]
        with patch.object(io, 'namespace_names', return_value={}), \
                patch.object(io, 'route_links', side_effect=PermissionError(errno.EACCES, 'denied')):
            dumps, names = io.collect_veth_peers(links, errors)
        io.interpret_links(records, {'link_dump': links, 'peer_dumps': dumps, 'namespace_replies': names})
        self.assertEqual(len(errors), 1)
        for record in records:
            self.assertEqual(record['attributes']['peer_name']['status'], 'permission_denied')
            self.assertEqual(io.value(record['attributes']['peer_namespace']), 'nsid 0')

    def test_same_namespace_pair_metadata_stays_in_host_boxes(self):
        data = network_capture()
        bridge = next(r for r in data['facts']['records'] if r['name'] == 'br0')
        pair = [veth('end1', '6', '8', 'Current'), veth('end2', '8', '6', 'Current')]
        for record in pair:
            record['attributes'].pop('peer_netnsid')
            link(record, 'master', bridge)
        with patch.object(io, 'route_links', side_effect=AssertionError('namespace query')):
            io.collect_veth_peers(link_replies(pair), [])
        data['facts']['link_dump'] = link_replies(pair)
        data['facts']['records'].extend(pair)
        view = io.build_topology(data)
        self.assertFalse(any(n['kind'] == 'network_peer' for n in view['nodes']))
        self.assertFalse(any(e.get('role') == 'peer' for e in view['edges']))
        for node in view['nodes']:
            if node['name'] in ('end1', 'end2'):
                self.assertEqual(io.identification_rows(node), [
                    'MAC: 02:00:00:00:00:01', 'Peer: 02:00:00:00:00:01'])
                self.assertEqual(node['label'], node['name'] + ' · up')
        self.assertEqual(len([n for n in view['nodes'] if n['name'] in ('end1', 'end2')]), 2)

    @unittest.skipUnless(shutil.which('node'), 'optional offline UI check requires Node.js')
    def test_peer_metadata_body_details_and_hardware_filter(self):
        host = veth()
        data = network_capture()
        bridge = next(r for r in data['facts']['records'] if r['name'] == 'br0')
        link(host, 'master', bridge)
        data['facts']['records'].append(host)
        view = io.build_topology(data)
        self.assertFalse(any(n['kind'] == 'network_peer' or 'peer_of' in n for n in view['nodes']))
        self.assertFalse(any(e.get('role') == 'peer' for e in view['edges']))
        host_node = next(n for n in view['nodes'] if n['name'] == host['name'])
        self.assertEqual(io.identification_rows(host_node), [
            'MAC: 02:00:00:00:00:01', 'Peer: Unknown'])
        peer = veth('host0', '2', '6')
        peer['attributes']['operstate'] = io.fact('down')
        peer['attributes']['address'] = io.fact('02:00:00:00:00:02')
        data['facts']['link_dump'] = link_replies([host], namespace=0)
        data['facts']['peer_dumps'] = {'0': link_replies([peer])}
        data['facts']['namespace_replies'] = {'blue': name_reply(0)}
        view = io.build_topology(data)
        host_node = next(n for n in view['nodes'] if n['name'] == host['name'])
        self.assertEqual(io.identification_rows(host_node), [
            'MAC: 02:00:00:00:00:01', 'Peer: 02:00:00:00:00:02'])
        document = io.render_html(view)
        payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
        checks = r"""
const host=data.nodes.find(n=>n.name==='vb0');
assert.ok(!data.nodes.some(n=>n.kind==='network_peer'));
collapsed.add(host.id);relayout();
assert.equal(nodeElements.get(data.nodes.find(n=>n.name==='br0').id).style.display,'');
showDetails(host.id);
const attrs=JSON.parse(document.getElementById('inspector-data').textContent).observations.attributes;
assert.equal(attrs.peer_name.value,'host0');
assert.equal(attrs.peer_namespace.value,'blue (nsid 0)');
assert.equal(attrs.peer_state.value,'down');
assert.equal(attrs.peer_address.value,'02:00:00:00:00:02');
"""
        result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                input=json.dumps(dict(data=payload, script=io.JS, graphChecks=checks)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(n.get('software') for n in io.build_topology(capture([host, bridge]))['nodes']))
