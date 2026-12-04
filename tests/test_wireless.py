import base64
import errno
import json
from pathlib import Path
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import MagicMock, patch

import iotree as io
from tests.test_core import capture, pci, record
from tests import netlink_attr as attr


class WirelessTests(unittest.TestCase):
    def test_wlan_collection_avoids_ethernet_reads_and_live_queries_for_sysfs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'devices/platform/radio/net/custom0'
            path.mkdir(parents=True)
            (path / 'type').write_text('1')
            (path / 'uevent').write_text('DEVTYPE=wlan\nINTERFACE=custom0\n')
            (path / 'carrier').write_text('1')
            (path / 'operstate').write_text('up')
            index = root / 'class/net'
            index.mkdir(parents=True)
            (index / 'custom0').symlink_to(path)
            with patch.object(io, 'wireless_query', side_effect=AssertionError('live query')), \
                    patch.object(io, 'bluez_objects', side_effect=AssertionError('live bus')):
                data = io.collect(directory)
        net = data['facts']['records'][0]
        self.assertEqual(net['attributes']['speed']['status'], 'not_applicable')
        self.assertEqual(net['attributes']['duplex']['status'], 'not_applicable')
        self.assertFalse(any('/speed' in s or '/duplex' in s
                             for e in data['facts']['errors'] for s in e['sources']))
        io.validate_capture(data)
        node = next(n for n in io.build_topology(data)['nodes'] if n['kind'] == 'network_interface')
        self.assertEqual(io.device_type(node)[0], 'WLAN')
        self.assertIn('up', node['label'])
        self.assertNotIn('duplex', node['label'])

    def test_wlan_ap_has_physical_directional_rates_and_interface_capability(self):
        owner = pci()
        net = record('net', 'radio0', owner['path'] + '/net/radio0', type='1', carrier='1',
                     operstate='up', uevent='DEVTYPE=wlan')
        net['attributes'].update({key: io.fact(val, sources=['netlink/nl80211/radio0/' + key])
                                  for key, val in {'wlan_iftype': '2', 'wlan_frequency': '5180',
                                      'wlan_ssid': base64.b64encode(b'Example <AP>').decode(),
                                      'wlan_peer': '02:11:22:33:44:55',
                                      'wlan_tx_bitrate': '866700000', 'wlan_rx_bitrate': '780000000'}.items()})
        view = io.build_topology(capture([owner, net]))
        wlan = next(n for n in view['nodes'] if n['kind'] == 'network_interface')
        ap = next(n for n in view['nodes'] if n['kind'] == 'wireless_ap')
        self.assertEqual(ap['parent'], wlan['id'])
        self.assertEqual(io.value(wlan['current_rate']), 866700000)
        self.assertEqual(wlan['max_rate']['status'], 'not_exposed')
        self.assertNotIn('866.7', wlan['label'])
        edge = next(e for e in view['edges'] if e['child'] == ap['id'])
        self.assertEqual(edge['kind'], 'physical')
        self.assertEqual(io.value(edge['tx_rate']), 866700000)
        self.assertEqual(io.value(edge['rx_rate']), 780000000)
        self.assertEqual(next(e for e in view['edges'] if e['child'] == wlan['id'])['kind'], 'logical')
        positions = io.diagram_layout(view)
        expected_label = 'TX: 866.7 Mb/s · RX: 780 Mb/s'
        gap = positions[ap['id']]['x'] - positions[wlan['id']]['x'] - io.CARD_WIDTH
        self.assertGreaterEqual(gap, max(io.COLUMN_GAP, len(expected_label) * 6 + 40))
        document = io.render_html(view)
        self.assertIn('Example &lt;AP&gt;', document)
        svg = ET.fromstring(document[document.index('<svg id="diagram"'):document.index('</svg>') + 6])
        group = next(e for e in svg.iter() if e.get('data-child') == ap['id'])
        self.assertNotIn('stroke-dasharray', next(e for e in group if e.tag.endswith('path')).attrib)
        text = ' '.join(group.itertext())
        self.assertIn('TX: 866.7 Mb/s', text)
        self.assertIn('RX: 780 Mb/s', text)
        spans = [e for e in group.iter() if e.tag.endswith('tspan')]
        self.assertEqual([(e.text, e.get('y')) for e in spans], [(expected_label, '0')])
        net['attributes']['carrier'] = io.fact('0')
        view = io.build_topology(capture([owner, net]))
        self.assertFalse(any(n['kind'] == 'wireless_ap' for n in view['nodes']))
        self.assertEqual(next(n for n in view['nodes'] if n['kind'] == 'network_interface')['current_rate']['status'], 'inactive')

    def bluetooth_records(self):
        owner = pci()
        owner['links']['iommu_group'] = io.fact('kernel/iommu_groups/7')
        usb = record('usb', '1-5', owner['path'] + '/usb1/1-5')
        ctrl = record('bluetooth_controller', 'hci0', usb['path'] + '/1-5:1.0/bluetooth/hci0',
                      Address='AA:BB:CC:DD:EE:FF', Name='Radio')
        device = record('bluetooth_device', 'dev_11_22_33_44_55_66',
                        'dbus/org.bluez/org/bluez/hci0/dev_11_22_33_44_55_66',
                        Address='11:22:33:44:55:66', Name='Speakers', Adapter='/org/bluez/hci0', Connected=True)
        audio = record('bluetooth_audio', 'fd0', device['path'] + '/sep1/fd0',
                       Device='/' + device['path'].split('dbus/org.bluez/', 1)[1],
                       UUID='0000110a-0000-1000-8000-00805f9b34fb', Codec=0,
                       Configuration=[17,21,2,53], State='idle')
        return owner, usb, ctrl, device, audio

    def test_bluetooth_virtual_inputs_and_audio_share_controller_and_inline_details(self):
        records = self.bluetooth_records()
        local = record('input_event', 'event13', 'devices/virtual/misc/uhid/input1/event13',
                       name='Mouse', phys='aa:bb:cc:dd:ee:ff', uniq='22:33:44:55:66:77',
                       **{'id/bustype': '0005', 'dev': '13:77'})
        remote = record('input_event', 'event14', 'devices/virtual/input/input2/event14',
                        name='Speakers (AVRCP)', uniq='11:22:33:44:55:66', **{'id/bustype': '0005'})
        data = capture([*records, local, remote])
        io.validate_capture(data)
        view = io.build_topology(io.decode_capture(json.dumps(data)))
        controller = next(n for n in view['nodes'] if n['kind'] == 'bluetooth_controller')
        children = [n for n in view['nodes'] if n['parent'] == controller['id']]
        self.assertEqual({n['name'] for n in children}, {'event13', 'event14', 'fd0'})
        self.assertTrue(all(io.value(n['iommu_group']) == 7 for n in children))
        audio = next(n for n in children if n['kind'] == 'bluetooth_audio')
        self.assertEqual(io.device_type(audio)[0], 'Audio playback')
        self.assertEqual(io.node_title(audio), 'fd0')
        self.assertNotIn('fd0', ' '.join(r['text'] for r in io.device_content(audio)['rows']))
        self.assertIn('Physical: 11:22:33:44:55:66', io.identification_rows(audio))
        self.assertIn('Speakers', audio['label'])
        self.assertIn('State: idle', io.identification_rows(audio))
        self.assertIn('Codec: SBC', io.identification_rows(audio))
        self.assertNotIn('device_path', audio)
        self.assertEqual(io.node_title(next(n for n in children if n['name'] == 'event13')), '13')
        self.assertIn('Bluetooth controller · devices',
                      [f['label'] for f in io.diagram_groups(view, io.diagram_layout(view))])
        self.assertTrue(all(e['kind'] == 'physical' for e in view['edges'] if e['parent'] == controller['id']))
        document = io.render_html(view)
        svg = ET.fromstring(document[document.index('<svg id="diagram"'):document.index('</svg>') + 6])
        for group in [e for e in svg.iter() if e.get('data-parent') == controller['id']]:
            self.assertNotIn('stroke-dasharray', next(e for e in group if e.tag.endswith('path')).attrib)

    def test_bluetooth_ownership_requires_unique_evidence_and_transport(self):
        records = self.bluetooth_records()
        event = record('input_event', 'event0', 'devices/virtual/input/input0/event0',
                       name='Mouse', **{'id/bustype': '0005'})
        view = io.build_topology(capture([*records[:-1], event]))
        self.assertFalse(any(n['kind'] in ('input_event', 'bluetooth_audio') for n in view['nodes']))
        duplicate = record('bluetooth_controller', 'hci1', records[1]['path'] + '/bluetooth/hci1',
                           Address='AA:BB:CC:DD:EE:FF')
        event['attributes']['phys'] = io.fact('aa:bb:cc:dd:ee:ff')
        view = io.build_topology(capture([*records, duplicate, event]))
        self.assertFalse(any(n['kind'] == 'input_event' for n in view['nodes']))

    def test_wireless_and_bluez_capture_validation(self):
        for key, bad in [('Codec', 256), ('Volume', 128), ('Delay', 65536),
                         ('Configuration', [1, 300]), ('State', 'playing'),
                         ('Device', '/org/bluez/../device'), ('UUID', 'not-a-uuid')]:
            records = self.bluetooth_records()
            records[-1]['attributes'][key] = io.fact(bad)
            with self.subTest(key=key), self.assertRaises(ValueError):
                io.validate_capture(capture(records))
        net = record('net', 'radio0', 'devices/platform/radio/net/radio0', type='1')
        net['wireless_replies'] = {'interface': io.message_fact(['%%%'], 'netlink/nl80211/radio0/interface')}
        with self.assertRaises(ValueError):
            io.validate_capture(capture([net]))

    def test_netlink_attributes_reject_truncation_and_decode_nested_rates(self):
        packet = struct.pack('HH', 8, 3) + struct.pack('I', 7)
        self.assertEqual(io.netlink_attributes(packet)[3], struct.pack('I', 7))
        with self.assertRaises(ValueError):
            io.netlink_attributes(packet[:-1])
        attrs = {5: struct.pack('I', 8667)}
        self.assertEqual(io.wireless_bitrate(attrs), 866700000)

    def test_dbus_decoder_handles_variants_arrays_and_invalid_lengths(self):
        self.assertEqual(io.DBusReader(b'\x01s\0\0\x03\0\0\0SBC\0', '<').read('v'), 'SBC')
        self.assertEqual(io.DBusReader(struct.pack('<III', 8, 1, 2), '<').read('au'), [1, 2])
        with self.assertRaises(ValueError):
            io.DBusReader(b'\xff\xff\xff\xffx', '<').read('s')

    def test_bluez_query_failure_preserves_controller(self):
        records = list(self.bluetooth_records()[:3])
        records[-1]['attributes']['Address'] = io.unavailable()
        with patch.object(io, 'bluez_objects', side_effect=PermissionError(errno.EACCES, 'denied')):
            errors = []
            io.collect_bluetooth(records, errors)
        self.assertEqual(errors[0]['status'], 'permission_denied')
        self.assertEqual(records[-1]['attributes']['Address']['status'], 'permission_denied')
        self.assertEqual(records[-1]['attributes']['Name']['value'], 'Radio')
        view = io.build_topology(capture(records))
        self.assertTrue(any(n['kind'] == 'bluetooth_controller' for n in view['nodes']))

    def test_bluez_collection_retains_only_relevant_properties_and_devices(self):
        records = list(self.bluetooth_records()[:3])
        prefix = '/org/bluez/hci0'
        devices = {
            prefix: {'org.bluez.Adapter1': {'Address': 'AA:BB:CC:DD:EE:FF', 'Powered': True}},
            prefix + '/dev_11_22_33_44_55_66': {'org.bluez.Device1': {
                'Address': '11:22:33:44:55:66', 'Name': 'Speakers', 'Adapter': prefix, 'Connected': True}},
            prefix + '/dev_22_33_44_55_66_77': {'org.bluez.Device1': {
                'Address': '22:33:44:55:66:77', 'Adapter': prefix, 'Connected': False}},
            prefix + '/dev_11_22_33_44_55_66/sep1/fd0': {'org.bluez.MediaTransport1': {
                'Device': prefix + '/dev_11_22_33_44_55_66', 'Codec': 0, 'State': 'active',
                'UUID': '0000110a-0000-1000-8000-00805f9b34fb', 'Configuration': [17, 21, 2, 53]}},
            prefix + '/service1/char1': {'org.bluez.GattCharacteristic1': {'Value': [1, 2]}},
        }
        errors = []
        with patch.object(io, 'bluez_objects', return_value=devices):
            io.collect_bluetooth(records, errors)
        self.assertEqual(errors, [])
        self.assertEqual({r['kind'] for r in records},
                         {'pci', 'usb', 'bluetooth_controller', 'bluetooth_device', 'bluetooth_audio'})
        self.assertEqual(len(records), 5)
        self.assertEqual(records[2]['attributes']['Powered']['value'], True)
        self.assertEqual(records[-1]['attributes']['Configuration']['value'], [17, 21, 2, 53])
        self.assertIn('/org.bluez.MediaTransport1/Codec', records[-1]['attributes']['Codec']['sources'][0])
        io.validate_capture(capture(records))

    def test_bluetooth_capture_direction_and_codec_require_profile_evidence(self):
        records = self.bluetooth_records()
        for uuid, expected, codec in [('0000110b-0000-1000-8000-00805f9b34fb', 'Audio capture', 'SBC'),
                                      ('0000111e-0000-1000-8000-00805f9b34fb', 'Bluetooth audio', '0')]:
            records[-1]['attributes']['UUID'] = io.fact(uuid)
            view = io.build_topology(capture(records))
            audio = next(n for n in view['nodes'] if n['kind'] == 'bluetooth_audio')
            self.assertEqual(io.device_type(audio)[0], expected)
            self.assertIn('Codec: ' + codec, io.identification_rows(audio))

    def test_two_bluetooth_controllers_use_exact_remote_and_ancestry_ownership(self):
        records = list(self.bluetooth_records())
        second = record('bluetooth_controller', 'hci1', records[1]['path'] + '/bluetooth/hci1',
                        Address='BB:CC:DD:EE:FF:00')
        records[3]['attributes']['Adapter'] = io.fact('/org/bluez/hci1')
        remote = record('input_event', 'event0', 'devices/virtual/input/input0/event0',
                        uniq='11:22:33:44:55:66', name='Remote', **{'id/bustype': '0005'})
        ancestry = record('input_event', 'event1', second['path'] + '/input/input1/event1',
                          name='Native', **{'id/bustype': '0005'})
        view = io.build_topology(capture([*records, second, remote, ancestry]))
        controller = next(n for n in view['nodes'] if n['kind'] == 'bluetooth_controller' and n['name'] == 'hci1')
        children = [n for n in view['nodes'] if n['parent'] == controller['id']]
        self.assertEqual({n['name'] for n in children}, {'event0', 'event1', 'fd0'})

    def test_netlink_queries_preserve_interface_data_when_station_is_denied(self):
        def attr(kind, payload):
            data = struct.pack('=HH', len(payload) + 4, kind) + payload
            return data + b'\0' * ((-len(data)) % 4)

        def reply(kind, serial, payload):
            return struct.pack('=IHHII', len(payload) + 16, kind, 0, serial, 0) + payload

        family = reply(16, 1, b'\x01\x01\0\0' + attr(1, struct.pack('=H', 42)))
        interface = reply(42, 2, b'\x07\x01\0\0' + attr(3, struct.pack('=I', 7))
                          + attr(5, struct.pack('=I', 2)) + attr(52, b'Example'))
        done = reply(3, 3, struct.pack('=i', 0))
        denied = reply(2, 4, struct.pack('=i', -errno.EPERM))
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recvmsg.side_effect = [(p, [], 0, (0, 0)) for p in (family, interface, done, denied)]
        with patch.object(io.socket, 'socket', return_value=connection):
            result = io.wireless_query(7, 'netlink/nl80211/radio0')
        self.assertEqual(base64.b64decode(result['interface']['value'][0]), interface[16:])
        self.assertEqual(result['stations']['errno'], errno.EPERM)
        net = record('net', 'radio0', 'devices/platform/radio/net/radio0', ifindex='7')
        io.interpret_wireless(net, result)
        self.assertEqual(io.value(net['attributes']['wlan_iftype']), '2')
        self.assertEqual(base64.b64decode(io.value(net['attributes']['wlan_ssid'])), b'Example')
        sent = [args[0][0] for args in connection.sendto.call_args_list]
        self.assertEqual([p[16] for p in sent], [3, 5, 1, 17])
        self.assertEqual(struct.unpack_from('=H', sent[-1], 6)[0], 0x301)

    def test_he_maximum_keeps_tx_rx_maps_and_iftype_independent(self):
        phy = [4, 64] + [0] * 9  # HE80, 0.8 us GI
        # RX: two streams at MCS 11; TX: one at MCS 9.
        rx_map, tx_map = 0xfffa, 0xfffd
        mcs = list(struct.pack('<HH', rx_map, tx_map))
        band = {'band': 1, 'iftypes': [2], 'he_phy': phy, 'he_mcs': mcs}
        record_data = record('net', 'radio0', 'devices/platform/radio/net/radio0',
                             type='1', uevent='DEVTYPE=wlan', wlan_iftype='2')
        record_data['attributes']['wlan_bands'] = io.fact([band], sources=['netlink/radio/bands'])
        record_data['attributes']['wlan_iftype'] = io.fact('2')
        maxima = io.wireless_maximum(record_data)
        self.assertEqual(io.value(maxima['rx']), 1201000000)
        self.assertEqual(io.value(maxima['tx']), 480400000)
        self.assertEqual(maxima['rx']['width_mhz'], 80)
        self.assertEqual(maxima['rx']['nss'], 2)
        self.assertEqual(maxima['rx']['mcs'], 11)
        band['he_mcs'] += [0] * 8  # Full kernel struct; width flags still cap HE80.
        record_data['attributes']['wlan_bands']['value'] = [band]
        self.assertEqual(io.value(io.wireless_maximum(record_data)['rx']), 1201000000)
        band['iftypes'] = [3]
        record_data['attributes']['wlan_bands']['value'] = [band]
        self.assertEqual(io.wireless_maximum(record_data)['tx']['status'], 'not_exposed')

    def test_malformed_radio_capability_does_not_discard_station_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            node = root / 'devices/platform/radio/net/radio0'
            node.mkdir(parents=True)
            for key, text in {'type': '1', 'uevent': 'DEVTYPE=wlan', 'ifindex': '7'}.items():
                (node / key).write_text(text)
            index = root / 'class/net'
            index.mkdir(parents=True)
            (index / 'radio0').symlink_to(node)
            interface = struct.pack('=I', 0) + attr(3, struct.pack('=I', 7)) + attr(5, struct.pack('=I', 2)) + attr(1, struct.pack('=I', 4))
            info = attr(8, attr(5, struct.pack('=I', 7800))) + attr(14, attr(5, struct.pack('=I', 8667)))
            station = bytes(4) + attr(6, bytes.fromhex('021122334455')) + attr(21, info)
            malformed = bytes(5)
            query = {key: io.message_fact([base64.b64encode(body).decode('ascii')], 'netlink/nl80211/radio0/' + key)
                     for key, body in [('interface', interface), ('wiphy', malformed), ('stations', station)]}
            with patch.object(io, 'discover_sysfs_mount', return_value=directory), \
                    patch.object(io, 'wireless_query', return_value=query):
                data = io.collect()
        net = data['facts']['records'][0]
        self.assertEqual(net['wireless_replies'], query)
        self.assertNotIn('wlan_bands', net['attributes'])
        io.validate_capture(data)
        view = io.build_topology(data)
        wlan = next(n for n in view['nodes'] if n['kind'] == 'network_interface')
        self.assertEqual(wlan['observations']['attributes']['wlan_bands']['status'], 'read_error')
        edge = next(e for e in view['edges'] if e['kind'] == 'physical')
        self.assertEqual(io.value(edge['tx_rate']), 780000000)
        self.assertEqual(io.value(edge['rx_rate']), 866700000)

    def test_he_maximum_wide_channels_and_directional_unavailability(self):
        phy = [12, 64] + [0] * 9  # 80 and 160 MHz
        mcs = list(struct.pack('<HHHH', 0xfffa, 0xffff, 0xfffa, 0xffff))
        net = record('net', 'radio0', 'devices/platform/radio/net/radio0', type='1', uevent='DEVTYPE=wlan')
        net['attributes']['wlan_bands'] = io.fact([
            {'band': 1, 'iftypes': [2], 'he_phy': phy, 'he_mcs': mcs}])
        net['attributes']['wlan_iftype'] = io.fact('2')
        maxima = io.wireless_maximum(net)
        self.assertEqual(io.value(maxima['rx']), 2402000000)
        self.assertEqual(maxima['tx']['status'], 'unknown')
        view = io.build_topology(capture([net]))
        wlan = next(n for n in view['nodes'] if n['kind'] == 'network_interface')
        self.assertIn('HE max TX: Unknown', io.identification_rows(wlan))
        self.assertIn('HE max RX: 2.402 Gb/s', io.identification_rows(wlan))

    def test_wlan_link_does_not_replace_missing_rx_with_tx(self):
        net = record('net', 'radio0', 'devices/platform/radio/net/radio0', type='1', carrier='1', uevent='DEVTYPE=wlan')
        net['attributes'].update({k: io.fact(v) for k, v in
                                  {'wlan_iftype': '2', 'wlan_peer': '02:11:22:33:44:55', 'wlan_tx_bitrate': '780000000'}.items()})
        net['attributes']['wlan_rx_bitrate'] = io.unavailable('permission_denied', ['netlink/radio/rx'])
        view = io.build_topology(capture([net]))
        edge = next(e for e in view['edges'] if e['kind'] == 'physical')
        self.assertEqual(edge['rx_rate']['status'], 'permission_denied')
        document = io.render_html(view)
        svg = ET.fromstring(document[document.index('<svg id="diagram"'):document.index('</svg>') + 6])
        group = next(e for e in svg.iter() if e.get('data-child') == edge['child'])
        self.assertIn('RX: Unavailable due to permission', ' '.join(' '.join(group.itertext()).split()))
        spans = [e for e in group.iter() if e.tag.endswith('tspan')]
        self.assertEqual(len(spans), 1)
        self.assertIn('TX: 780 Mb/s · RX: Unavailable due to permission', spans[0].text)
        positions = io.diagram_layout(view)
        gap = positions[edge['child']]['x'] - positions[edge['parent']]['x'] - io.CARD_WIDTH
        self.assertGreaterEqual(gap, len(spans[0].text) * 6 + 40)

    def test_split_wiphy_capabilities_merge_only_the_selected_radio(self):
        def attr(kind, payload):
            raw = struct.pack('=HH', len(payload) + 4, kind) + payload
            return raw + b'\0' * ((-len(raw)) % 4)

        def packet(radio, capability):
            iftypes = attr(1, attr(2, b''))
            iftype_entry = attr(1, iftypes + capability)
            return {1: struct.pack('=I', radio), 22: attr(1, attr(9, iftype_entry))}

        phy = [4, 64] + [0] * 9
        mcs = list(struct.pack('<HH', 0xfffa, 0xfffa))
        packets = [packet(1, attr(3, b'other radio')), packet(0, attr(3, bytes(phy))), packet(0, attr(4, bytes(mcs)))]
        self.assertEqual(io.wireless_bands(packets, struct.pack('=I', 0)),
                         [{'band': 1, 'iftypes': [2], 'he_phy': phy, 'he_mcs': mcs}])

    def test_dbus_query_authentication_framing_and_no_service_activation(self):
        def reply(serial, signature, body):
            header = b'\x05\x01u\0' + struct.pack('<I', serial)
            header += b'\x08\x01g\0' + bytes([len(signature)]) + signature.encode() + b'\0'
            fixed = struct.pack('<BBBBIII', ord('l'), 2, 0, 1, len(body), 100 + serial, len(header))
            return fixed + header + b'\0' * ((-len(header)) % 8) + body

        incoming = bytearray(b'OK 00000000000000000000000000000000\r\n'
                             + reply(1, 's', b'\x04\0\0\0:1.2\0')
                             + reply(2, 'a{oa{sa{sv}}}', b'\0' * 8))
        connection = MagicMock()
        connection.__enter__.return_value = connection

        def receive(length):
            data = bytes(incoming[:min(length, 3)])
            del incoming[:len(data)]
            return data

        connection.recv.side_effect = receive
        with patch.object(io.socket, 'socket', return_value=connection), \
                patch.dict(io.os.environ, {'DBUS_SYSTEM_BUS_ADDRESS': 'tcp:host=unwanted'}):
            self.assertEqual(io.bluez_objects('/custom/system.socket'), {})
        connection.connect.assert_called_once_with('/custom/system.socket')
        messages = [args[0][0] for args in connection.sendall.call_args_list]
        self.assertTrue(messages[0].startswith(b'\0AUTH EXTERNAL '))
        self.assertEqual(messages[1], b'BEGIN\r\n')
        self.assertEqual([p[2] for p in messages[2:]], [2, 2])
        self.assertIn(b'GetManagedObjects', messages[-1])

    def test_non_ethernet_speed_fields_are_not_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / 'devices/virtual/net/lo'
            device.mkdir(parents=True)
            (device / 'type').write_text('772')
            index = root / 'class/net'
            index.mkdir(parents=True)
            (index / 'lo').symlink_to(device)
            reads = []
            original = io.Sysfs.read

            def read(fs, relative, binary=False):
                reads.append(relative)
                return original(fs, relative, binary)

            with patch.object(io.Sysfs, 'read', read):
                data = io.collect(directory)
        self.assertNotIn('class/net/lo/speed', reads)
        self.assertNotIn('class/net/lo/duplex', reads)
        self.assertEqual(len(io.build_topology(data)['nodes']), 1)


if __name__ == '__main__':
    unittest.main()
