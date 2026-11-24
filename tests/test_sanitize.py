"""Format-aware output sanitization with ordinary capture/replay semantics."""
import base64
import copy
from io import StringIO
import ipaddress
import json
from pathlib import Path
import re
import socket
import tempfile
import unittest
from unittest.mock import patch

import iotree as io
from tests.test_core import capture, pci, record
from tests.test_routes import route


def attrs(data, name):
    return next(r['attributes'] for r in data['facts']['records'] if r['name'] == name)


class SanitizeTests(unittest.TestCase):
    def test_serials_names_sentinels_and_repeatable_assignments(self):
        owner = pci()
        usb = record('usb', '1-2', owner['path'] + '/usb1/1-2',
                     serial='PRIVATE-ALPHA', product='Named device', manufacturer='Vendor')
        other = record('usb', '1-3', owner['path'] + '/usb1/1-3', serial='PRIVATE-BETA')
        event = record('input_event', 'event0', usb['path'] + '/input/input0/event0',
                       name='Named input', uniq='PRIVATE-ALPHA', phys='usb-1-2/PRIVATE-ALPHA/input0',
                       **{'id/bustype': '0003'})
        net = record('net', 'eth0', owner['path'] + '/net/eth0', type='1',
                     address='00:00:00:00:00:00', peer_address='ff:ff:ff:ff:ff:ff')
        data = capture([owner, usb, other, event, net])
        data['collection_account'] = 'named-account'
        original = copy.deepcopy(data)
        cleaned = io.sanitize_capture(data)
        self.assertEqual(data, original)
        self.assertEqual(set(cleaned), set(data))
        self.assertEqual(set(cleaned['facts']), set(data['facts']))
        self.assertEqual(io.value(attrs(cleaned, '1-2')['serial']), 'SN000001')
        self.assertEqual(io.value(attrs(cleaned, '1-3')['serial']), 'SN000002')
        self.assertEqual(io.value(attrs(cleaned, 'event0')['uniq']), 'SN000001')
        self.assertEqual(io.value(attrs(cleaned, 'event0')['phys']), 'usb-1-2/SN000001/input0')
        self.assertEqual(cleaned['target'], data['target'])
        self.assertEqual(cleaned['collection_account'], data['collection_account'])
        self.assertEqual([r['name'] for r in cleaned['facts']['records']], [r['name'] for r in data['facts']['records']])
        for key in ('product', 'manufacturer'):
            self.assertEqual(attrs(cleaned, '1-2')[key], attrs(data, '1-2')[key])
        self.assertEqual(attrs(cleaned, 'eth0'), attrs(data, 'eth0'))
        self.assertNotIn('PRIVATE-', json.dumps(cleaned))
        data['facts']['records'].reverse()
        reversed_clean = io.sanitize_capture(data)
        self.assertEqual(list(reversed(reversed_clean['facts']['records'])), cleaned['facts']['records'])
        for _ in range(3):
            cleaned = io.sanitize_capture(io.decode_capture(json.dumps(cleaned)))
            io.render_html(io.build_topology(cleaned))
            self.assertEqual(set(cleaned), set(original))

    def test_bluetooth_mac_copies_and_object_references_keep_ownership(self):
        owner = pci()
        controller = record('bluetooth_controller', 'hci0', owner['path'] + '/bluetooth/hci0',
                            Address='A0:B1:C2:D3:E4:F5', Name='Named radio')
        path = '/org/bluez/hci0/dev_12_34_56_78_9A_BC'
        device = record('bluetooth_device', path.rsplit('/', 1)[1], 'dbus/org.bluez' + path,
                        Address='12:34:56:78:9A:BC', Name='Named speakers', Adapter='/org/bluez/hci0', Connected='true')
        audio = record('bluetooth_audio', 'fd0', 'dbus/org.bluez' + path + '/sep1/fd0',
                       Device=path, UUID='0000110a-0000-1000-8000-00805f9b34fb', Codec='0')
        event = record('input_event', 'event0', 'devices/virtual/input/input0/event0',
                       name='Named remote', uniq='12:34:56:78:9a:bc', phys='a0:b1:c2:d3:e4:f5/input0',
                       **{'id/bustype': '0005'})
        data = capture([owner, controller, device, audio, event])
        data['facts']['errors'] = [io.unavailable('read_error', ['dbus/org.bluez' + path + '/State'],
                                                error='Read failed for 12:34:56:78:9A:BC')]
        cleaned = io.sanitize_capture(data)
        remote = next(r for r in cleaned['facts']['records'] if r['kind'] == 'bluetooth_device')
        mac = io.value(remote['attributes']['Address'])
        self.assertRegex(mac, r'^02(?::[0-9A-Fa-f]{2}){5}$')
        self.assertEqual(io.value(attrs(cleaned, 'event0')['uniq']).lower(), mac.lower())
        self.assertEqual(remote['name'], 'dev_' + mac.replace(':', '_'))
        self.assertEqual(io.value(attrs(cleaned, 'fd0')['Device']), '/org/bluez/hci0/' + remote['name'])
        self.assertEqual(io.value(attrs(cleaned, 'fd0')['UUID']), io.value(audio['attributes']['UUID']))
        document = io.render_html(io.build_topology(cleaned))
        for private in ('12:34:56:78:9A:BC', '12:34:56:78:9a:bc', 'dev_12_34_56_78_9A_BC',
                        'a0:b1:c2:d3:e4:f5', 'A0:B1:C2:D3:E4:F5'):
            self.assertNotIn(private, json.dumps(cleaned))
            self.assertNotIn(private, document)
        for name in ('Named radio', 'Named speakers', 'Named remote'):
            self.assertIn(name, document)
        view = io.build_topology(cleaned)
        ctrl = next(n for n in view['nodes'] if n['kind'] == 'bluetooth_controller')
        self.assertEqual({n['name'] for n in view['nodes'] if n['parent'] == ctrl['id']}, {'event0', 'fd0'})
        io.sanitize_capture(cleaned)

    def test_short_numeric_serials_do_not_change_measurements_or_protocol_ids(self):
        usb = record('usb', '1-2', 'devices/platform/usb1/1-2', serial='1234',
                     idVendor='1234', idProduct='1234', product='1234', speed='1234')
        mac_serial = record('usb', '1-3', 'devices/platform/usb1/1-3', serial='12:34:56:78:9a:bc')
        block = record('block', 'disk0', 'devices/platform/block/disk0', size='1234')
        cleaned = io.sanitize_capture(capture([usb, mac_serial, block]))
        new = attrs(cleaned, '1-2')
        self.assertRegex(io.value(new['serial']), r'^SN\d+$')
        for key in ('idVendor', 'idProduct', 'product', 'speed'):
            self.assertEqual(new[key], usb['attributes'][key])
        self.assertEqual(attrs(cleaned, 'disk0')['size'], block['attributes']['size'])
        self.assertRegex(io.value(attrs(cleaned, '1-3')['serial']), r'^02(?::[0-9a-f]{2}){5}$')

    def test_nvme_sharing_and_lvm_uuid_components_survive(self):
        nqn = 'nqn.2020-01.example:private-subsystem'
        namespace = '12345678-9abc-4def-8123-456789abcdef'
        records = []
        for i in (0, 1):
            owner = pci('0000:0{}:00.0'.format(i + 1))
            ctrl = record('nvme', 'nvme' + str(i), owner['path'] + '/nvme/nvme' + str(i),
                          serial='PRIVATE-NVME-' + str(i), subsysnqn=nqn, model='Named NVMe', firmware_rev='FW01')
            block = record('block', 'nvme{}n1'.format(i), ctrl['path'] + '/nvme{}n1'.format(i),
                           size='1024', nsid='1', uuid=namespace if i == 0 else namespace.upper(),
                           nguid=namespace.replace('-', ''), eui='1122334455667788')
            records.extend((owner, ctrl, block))
        data = capture(records)
        disk = records[2]
        vg = 'Abc123Def456Ghi789Jkl012Mno345Pq'
        dashed = '-'.join(vg[a:b] for a, b in ((0, 6), (6, 10), (10, 14), (14, 18), (18, 22), (22, 26), (26, 32)))
        lv = record('block', 'dm-0', 'devices/virtual/block/dm-0', size='512',
                    **{'dm/name': 'named--pool-named--lv', 'dm/uuid': 'LVM-' + vg + 'b' * 32})
        lv['links']['slave:nvme0n1'] = io.fact(disk['path'])
        data['facts']['records'].append(lv)
        data['facts']['lvm'] = io.fact(json.dumps([dict(pv_name='/dev/nvme0n1', pv_uuid='c' * 32,
            vg_name='named-pool', vg_uuid=dashed, pv_size='524288', dev='259:0')]))
        disk['attributes']['dev'] = io.fact('259:0')
        cleaned = io.sanitize_capture(data)
        uuids = [io.value(attrs(cleaned, 'nvme{}n1'.format(i))['uuid']).lower() for i in (0, 1)]
        self.assertEqual(uuids[0], uuids[1])
        self.assertRegex(uuids[0], io.BLUETOOTH_UUID)
        self.assertEqual(uuids[0].replace('-', ''), io.value(attrs(cleaned, 'nvme0n1')['nguid']))
        self.assertRegex(io.value(attrs(cleaned, 'nvme0n1')['eui']), r'^[0-9a-f]{16}$')
        new_vg = json.loads(cleaned['facts']['lvm']['value'])[0]['vg_uuid'].replace('-', '')
        self.assertEqual(io.value(attrs(cleaned, 'dm-0')['dm/uuid'])[4:36], new_vg)
        view = io.build_topology(cleaned)
        self.assertEqual(sum(n['kind'] == 'nvme_namespace' for n in view['nodes']), 1)
        self.assertEqual(sum(n['kind'] == 'nvme_reference' for n in view['nodes']), 1)
        self.assertEqual({n['name'] for n in view['nodes'] if n['kind'] in ('volume_group', 'logical_volume')},
                         {'named-pool', 'named-lv'})
        for private in (nqn, namespace, vg, dashed, 'PRIVATE-NVME-', '1122334455667788'):
            self.assertNotIn(private, json.dumps(cleaned))
        io.sanitize_capture(cleaned)

    def test_encoded_ata_and_pci_serials_retain_unrelated_bytes_and_checksum(self):
        serial, wwn = 'PRIVATE-ATA-SERIAL', '5123456789abcdef'
        words = [0] * 256
        words[76] = 14
        encoded = serial.encode().ljust(20, b' ')
        words[10:20] = [int.from_bytes(encoded[i:i + 2], 'big') for i in range(0, 20, 2)]
        words[108:112] = [int(wwn[i:i + 4], 16) for i in range(0, 16, 4)]
        words[255] = 0xa5
        words[255] |= (-sum((w & 0xff) + (w >> 8) for w in words) & 0xff) << 8
        ata = record('ata_device', 'dev1.0', 'devices/platform/sata/ata1/dev1.0',
                     id=' '.join(format(w, '04x') for w in words))
        owner = pci()
        config = bytearray(512)
        config[256:260] = (3 | 1 << 16).to_bytes(4, 'little')
        config[260:268] = int(wwn, 16).to_bytes(8, 'little')
        owner['attributes']['config'] = io.fact(base64.b64encode(config).decode(),
                                                bytes_read=len(config), reported_size=4096)
        usb = record('usb', '1-2', owner['path'] + '/usb1/1-2', serial=serial)
        cleaned = io.sanitize_capture(capture([owner, ata, usb]))
        new_words = [int(w, 16) for w in io.value(attrs(cleaned, 'dev1.0')['id']).split()]
        new_config = base64.b64decode(io.value(attrs(cleaned, owner['name'])['config']))
        new_serial = b''.join(w.to_bytes(2, 'big') for w in new_words[10:20]).decode().strip()
        self.assertEqual(new_serial, io.value(attrs(cleaned, '1-2')['serial']))
        new_wwn = ''.join(format(w, '04x') for w in new_words[108:112])
        self.assertEqual(int.from_bytes(new_config[260:268], 'little'), int(new_wwn, 16))
        self.assertNotEqual(new_wwn, wwn)
        self.assertEqual(new_config[:260] + new_config[268:], config[:260] + config[268:])
        self.assertEqual(len(new_config), len(config))
        self.assertEqual(attrs(cleaned, owner['name'])['config']['bytes_read'], len(config))
        self.assertEqual(sum((w & 0xff) + (w >> 8) for w in new_words) % 256, 0)
        for i in set(range(256)) - set(range(10, 20)) - set(range(108, 112)) - {255}:
            self.assertEqual(new_words[i], words[i])
        io.sanitize_capture(cleaned)

    def test_bcache_paths_sas_and_other_mapper_identifiers_keep_valid_formats(self):
        cache_id = 'b41b29ac-7fae-4432-9001-86cbb46f9585'
        block = record('block', 'bcache0', 'devices/virtual/block/bcache0', size='1024')
        block['links'].update({'bcache/dev': io.fact(block['path']),
                               'bcache/cache': io.fact('fs/bcache/' + cache_id, sources=['fs/bcache/' + cache_id])})
        disk = record('block', 'disk0', 'devices/platform/storage/block/disk0', size='1024')
        disk['links']['bcache/set'] = io.fact('fs/bcache/' + cache_id)
        sas = record('sas_expander', 'expander-0:0', 'devices/platform/sas/expander-0:0',
                     sas_address='0x5123456789abcdef')
        mapped = record('block', 'dm-0', 'devices/virtual/block/dm-0', size='1024',
                        **{'dm/name': 'named-mapper', 'dm/uuid': 'CRYPT-LUKS2-private-id-named-mapper'})
        mapped['links']['slave:bcache0'] = io.fact(block['path'])
        cleaned = io.sanitize_capture(capture([disk, block, sas, mapped]))
        records = {r['name']: r for r in cleaned['facts']['records']}
        cache = io.value(records['bcache0']['links']['bcache/cache'])
        self.assertRegex(cache, r'^fs/bcache/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
        self.assertEqual(cache, io.value(records['disk0']['links']['bcache/set']))
        self.assertEqual(records['bcache0']['links']['bcache/cache']['sources'], [cache])
        self.assertRegex(io.value(attrs(cleaned, 'expander-0:0')['sas_address']), r'^0x5[0-9a-f]{15}$')
        self.assertEqual(io.value(attrs(cleaned, 'dm-0')['dm/name']), 'named-mapper')
        self.assertRegex(io.value(attrs(cleaned, 'dm-0')['dm/uuid']), r'^sanitized-dm-\d+$')
        self.assertNotIn(cache_id, json.dumps(cleaned))
        self.assertNotIn('private-id', json.dumps(cleaned))
        io.sanitize_capture(cleaned)

    def test_route_addresses_keep_families_prefixes_subnets_and_equality(self):
        routes = [route(destination='172.23.4.0', prefix=24, source='172.23.4.9', gateway='172.23.4.1'),
                  route(gateway='172.23.4.1'),
                  route(destination='10.45.0.0', prefix=16, source='10.45.6.7'),
                  route(family=socket.AF_INET6, destination='fd12:3456:789a::', prefix=64,
                        source='fd12:3456:789a::9', gateway='fd12:3456:789a::1')]
        routes[0]['from'] = '172.23.0.0/16'
        net = record('net', 'eth0', 'devices/platform/net/net/eth0', type='1', routes=json.dumps(routes))
        cleaned = io.sanitize_capture(capture([net]))
        new = json.loads(io.value(attrs(cleaned, 'eth0')['routes']))
        self.assertEqual(new[1]['destination'], 'default')
        self.assertEqual(new[0]['gateway'], new[1]['gateway'])
        for old, row in zip(routes, new):
            for key in ('destination', 'source', 'gateway', 'from'):
                if not old[key] or old[key] == 'default':
                    self.assertEqual(old[key], row[key])
                    continue
                self.assertNotEqual(old[key], row[key])
                parsed = ipaddress.ip_network(row[key]) if '/' in row[key] else ipaddress.ip_address(row[key])
                self.assertEqual(parsed.version, old['family'])
                if '/' in old[key]:
                    self.assertEqual(parsed.prefixlen, ipaddress.ip_network(old[key]).prefixlen)
            if row['destination'] != 'default':
                self.assertIn(ipaddress.ip_address(row['source']), ipaddress.ip_network(row['destination']))
        self.assertTrue(ipaddress.ip_network(new[0]['destination']).subnet_of(ipaddress.ip_network(new[0]['from'])))
        io.sanitize_capture(cleaned)

    def test_live_and_replay_cli_use_the_shared_filter_for_json_and_html(self):
        owner = pci()
        usb = record('usb', '1-2', owner['path'] + '/usb1/1-2', serial='PRIVATE-CLI-SERIAL')
        net = record('net', 'eth0', owner['path'] + '/net/eth0', type='1', address='12:34:56:78:9a:bc')
        data = capture([owner, usb, net], root=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(data))
            for replay in (False, True):
                for json_output in (False, True):
                    with self.subTest(replay=replay, json_output=json_output):
                        args = ['--sanitize'] + (['--replay', str(path)] if replay else []) + (['--capture'] if json_output else [])
                        stdout = StringIO()
                        with patch.object(io, 'collect', return_value=data) as collect, \
                                patch.object(io, 'sanitize_capture', wraps=io.sanitize_capture) as sanitize, \
                                patch('sys.stdout', stdout):
                            self.assertEqual(io.main(args), 0)
                        self.assertEqual(collect.call_count, 0 if replay else 1)
                        sanitize.assert_called_once()
                        document = stdout.getvalue()
                        self.assertNotIn('PRIVATE-CLI-SERIAL', document)
                        self.assertNotIn('12:34:56:78:9a:bc', document)
                        self.assertIn('SN000001', document)
                        if json_output:
                            cleaned = io.decode_capture(document)
                            self.assertEqual(set(cleaned), set(data))
                            path.write_text(document)
                        else:
                            self.assertIn('<svg id="diagram"', document)
                            payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
                            self.assertEqual(next(n for n in payload['nodes'] if n['kind'] == 'usb')['name'], '1-2')
        self.assertEqual(io.value(usb['attributes']['serial']), 'PRIVATE-CLI-SERIAL')
