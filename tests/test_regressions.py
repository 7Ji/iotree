"""Contract regressions using constructed observations, never live inventories."""
import base64
import copy
import errno
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import iotree as io
from tests.test_core import capture, pci, record
from tests import test_core


class RegressionTests(unittest.TestCase):
    def test_diagnostic_lines_identify_each_node_and_absent_nodes(self):
        view = io.build_topology(capture([pci()]))
        source = 'kernel/debug/mmc0/ios'
        for node in view['nodes'][:2]:
            node['failure'] = io.unavailable('permission_denied', [source, 'another/source'])
        view['collection_errors'] = [io.unavailable('read_error', ['class/net/lo/speed']),
                                     io.unavailable('read_error', ['class/net/lo/duplex'])]
        document = io.render_html(view)
        info = document.split('</dialog>', 1)[0].replace('\n', '')
        self.assertEqual(info.count('data-detail-node='), 3)
        self.assertEqual(info.count('<h3>Unavailable due to permission</h3><ul>'), 1)
        self.assertEqual(info.count('<h3>Unavailable due to read error</h3><ul>'), 1)
        self.assertNotIn('Unavailable due to permission: ', info)
        self.assertIn('<s title="Node not in result"><button', info)
        self.assertIn('Ethernet · lo</button></s>', info)
        self.assertNotIn('<span class="warning">', info)
        self.assertIn('.diagnostics s button{text-decoration:line-through}', io.CSS)
        self.assertNotIn('<pre>', info)
        self.assertNotIn(' details</button>', info)
        self.assertNotIn('<code>' + source + '</code>', info)
        self.assertNotIn('</button> ' + view['nodes'][0]['name'], info)

    def test_diagnostic_suffix_uses_identity_not_operating_summary(self):
        endpoint = pci()
        interface = record('net', 'eth0', endpoint['path'] + '/net/eth0',
                           type='1', address='02:00:00:00:00:01')
        interface['attributes']['speed'] = io.unavailable('read_error', ['class/net/eth0/speed'])
        info = io.render_html(io.build_topology(capture([endpoint, interface]))).split('</dialog>', 1)[0]
        self.assertIn('Ethernet · eth0</button> 02:00:00:00:00:01', info)
        self.assertNotIn('unknown duplex', info)
        self.assertNotIn('</button> Unavailable', info)

    def test_diagnostic_nodes_use_natural_order(self):
        view = io.build_topology(capture([pci()]))
        for node, name in zip(view['nodes'], ['eno10', 'eno2', 'eno1']):
            node['name'] = name
            if 'address' in node:
                node['address'] = name
            node['failure'] = io.unavailable('read_error', ['source/' + name])
        info = io.render_html(view).split('</dialog>', 1)[0]
        self.assertLess(info.index(' · eno1</button>'), info.index(' · eno2</button>'))
        self.assertLess(info.index(' · eno2</button>'), info.index(' · eno10</button>'))

    def test_usb_hid_event_boxes_preserve_ownership_and_identity(self):
        endpoint = pci()
        usb = record('usb', '1-2', endpoint['path'] + '/usb1/1-2', product='Keyboard')
        path = usb['path'] + '/1-2:1.0/0003:1234:5678.0001/input/input7'
        events = [record('input_event', 'event' + str(i), path + '/event' + str(i),
                         name='Keyboard keys', **{'id/bustype': '0003', 'dev': '13:' + str(64+i)})
                  for i in (2, 3)]
        other = record('input_event', 'event9', 'devices/virtual/input/input9/event9',
                       name='Virtual', **{'id/bustype': '0003'})
        view = io.build_topology(capture([endpoint, usb, *events, other]))
        nodes = [n for n in view['nodes'] if n['kind'] == 'input_event']
        self.assertEqual(len(nodes), 2)
        parent = next(n for n in view['nodes'] if n['kind'] == 'usb')
        self.assertTrue(all(n['parent'] == parent['id'] for n in nodes))
        self.assertTrue(all(e['kind'] == 'logical' for e in view['edges'] if e['child'] in {n['id'] for n in nodes}))
        document = io.render_html(view)
        self.assertIn('/dev/input/event2', document)
        self.assertIn('Keyboard keys', document)
        self.assertIn('Input event', document)
        self.assertEqual(io.node_title(nodes[0]), '2')
        self.assertEqual(io.device_content(nodes[0])['rows'][0]['text'], 'Keyboard keys')
        self.assertEqual(nodes[0]['device_path'], '/dev/input/event2')
        io.validate_capture(capture([endpoint, usb, *events, other]))

    def test_native_controller_types_use_role_and_keep_driver_in_content(self):
        host = record('mmc_host', 'mmc0', 'devices/platform/arbitrary-storage/mmc_host/mmc0')
        net = record('net', 'eth0', 'devices/platform/arbitrary-network/net/eth0', type='1')
        data = capture([host, net])
        data['facts']['ancestors'] = {
            'devices/platform/arbitrary-storage': {'driver': io.fact('bus/platform/drivers/unrecognized-storage')},
            'devices/platform/arbitrary-network': {'driver': io.fact('bus/platform/drivers/unrecognized-network')}}
        view = io.build_topology(data)
        storage = next(n for n in view['nodes'] if n['kind'] == 'storage_controller')
        network = next(n for n in view['nodes'] if n['kind'] == 'network_controller')
        self.assertEqual(io.device_type(storage)[0], 'SD/MMC controller')
        self.assertEqual(io.device_type(network)[0], 'Network controller')
        self.assertIn('unrecognized-storage', storage['label'])
        frames = io.diagram_groups(view, io.diagram_layout(view))
        self.assertIn('SD/MMC controller · devices', [f['label'] for f in frames])
        self.assertNotIn('unrecognized-storage controller · devices', [f['label'] for f in frames])

    def test_sibling_mmc_bundles_reserve_nested_frame_clearance(self):
        records = []
        for index in (0, 1):
            base = 'devices/platform/controller' + str(index)
            host = base + '/mmc_host/mmc' + str(index)
            card = host + '/mmc' + str(index) + ':0001'
            records.extend([record('mmc_host', 'mmc' + str(index), host),
                            record('mmc_card', 'mmc' + str(index) + ':0001', card, name='Card')])
            records.append(record('block', 'mmcblk' + str(index), card + '/block/mmcblk' + str(index), size='2048'))
        view = io.build_topology(capture(records))
        frames = io.diagram_groups(view, io.diagram_layout(view))
        controllers = sorted([f['bounds'] for f in frames if f['label'] == 'SD/MMC controller · devices'], key=lambda b: b['y'])
        self.assertEqual(len(controllers), 2)
        self.assertGreaterEqual(controllers[1]['y'] - controllers[0]['y'] - controllers[0]['height'], 8)

    def test_single_bundle_has_no_blanket_layout_padding(self):
        host = record('mmc_host', 'mmc0', 'devices/platform/controller/mmc_host/mmc0')
        view = io.build_topology(capture([host]))
        positions = io.diagram_layout(view)
        self.assertEqual(min(p['y'] for p in positions.values()), io.DIAGRAM_MARGIN)
        self.assertEqual(len({p['y'] + p['height'] / 2 for p in positions.values()}), 1)

    def test_pci_type_names_come_from_class_not_device_identity(self):
        cases = {'0x060400': 'PCI bridge', '0x060000': 'Host bridge',
                 '0x0c0330': 'USB controller', '0x030000': 'VGA compatible controller',
                 '0x020000': 'Ethernet controller', '0x040300': 'Audio device',
                 '0x010400': 'RAID bus controller', '0x010802': 'Non-Volatile memory controller',
                 '0x038000': 'Display controller', '0x050000': 'RAM memory',
                 '0x030100': 'XGA compatible controller',
                 '0x040100': 'Multimedia audio controller',
                 '0x101000': 'Entertainment encryption device',
                 '0xfe0000': 'Unknown device', 'invalid': 'Unknown device'}
        for code, expected in cases.items():
            node = {'kind': 'pci', 'observations': pci(**{'class': code})}
            self.assertEqual(io.device_type(node)[0], expected)
        self.assertEqual(io.device_type({'kind': 'pci'})[0], 'Unknown device')
        self.assertEqual(io.device_type({'kind': 'pci_root'})[0], 'PCI Root')
        self.assertEqual(io.device_type({'kind': 'system'})[0], 'System')
        endpoint = pci(**{'class': '0x020000'})
        document = io.render_html(io.build_topology(capture([endpoint])))
        self.assertIn('Ethernet controller', document)
        self.assertNotIn('textLength="94"', document)

    def test_pci_mmc_controller_type_uses_observed_host(self):
        for code in ('0xff0000', '0x080500', '0x000000', '0x088000', None):
            with self.subTest(pci_class=code):
                endpoint = pci(**({'class': code} if code else {}))
                host = record('mmc_host', 'mmc0', endpoint['path'] + '/mmc_host/mmc0')
                data = capture([endpoint, host])
                io.validate_capture(data)
                view = io.build_topology(data)
                owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
                mmc = next(n for n in view['nodes'] if n['kind'] == 'mmc_host')
                self.assertEqual(io.device_type(owner)[:2], ('SD Host controller', 'rectangle'))
                self.assertEqual(owner['id'], 'pci:' + endpoint['path'])
                self.assertEqual(owner['address'], endpoint['name'])
                self.assertEqual(owner['observations'], endpoint)
                self.assertEqual(owner['parent'], 'pci_root:devices/pci0000:00')
                self.assertEqual(mmc['parent'], owner['id'])
                self.assertEqual(owner['functions'], {'SD Host controller': [mmc['id']]})
                frames = io.diagram_groups(view, io.diagram_layout(view))
                self.assertIn('SD/MMC controller · devices', [f['label'] for f in frames])
                self.assertIn('SD Host controller', io.render_html(view))

        endpoint = pci(**{'class': '0xff0000'})
        endpoint['id_label'] = 'SD Card Reader'
        endpoint['links']['driver'] = io.fact('bus/pci/drivers/rtsx_pci')
        view = io.build_topology(capture([endpoint]))
        owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
        self.assertEqual(io.device_type(owner)[0], 'Unknown device')

    def test_pci_function_types_follow_owned_endpoints(self):
        cases = [
            ('usb', 'usb1', 'usb1', {}, 'USB controller'),
            ('net', 'eth0', 'net/eth0', {'type': '1'}, 'Ethernet controller'),
            ('net', 'wlan0', 'net/wlan0', {'type': '1', 'uevent': 'DEVTYPE=wlan'}, 'Network controller'),
            ('bluetooth_controller', 'hci0', 'bluetooth/hci0', {}, 'Bluetooth'),
            ('ata_port', 'ata1', 'ata1', {}, 'SATA controller'),
            ('scsi_host', 'host0', 'host0', {}, 'SCSI storage controller'),
            ('sas_port', 'port-0:0', 'port-0:0', {}, 'Serial Attached SCSI controller'),
            ('sas_phy', 'phy-0:0', 'phy-0:0', {}, 'Serial Attached SCSI controller'),
            ('nvme', 'nvme0', 'nvme/nvme0', {}, 'Non-Volatile memory controller'),
            ('display_output', 'card0-HDMI-A-1', 'drm/card0/card0-HDMI-A-1', {}, 'Display controller'),
            ('video_io', 'video0', 'video4linux/video0', {}, 'Multimedia video controller'),
            ('audio_card', 'card0', 'sound/card0', {}, 'Audio device'),
        ]
        for kind, name, suffix, attrs, expected in cases:
            with self.subTest(kind=kind, name=name):
                endpoint = pci(**{'class': '0xff0000'})
                child = record(kind, name, endpoint['path'] + '/' + suffix, **attrs)
                view = io.build_topology(capture([endpoint, child]))
                owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
                self.assertEqual(io.device_type(owner)[0], expected)
                self.assertEqual(set(owner['functions']), {expected})

    def test_pci_function_evidence_stops_at_bus_devices_and_pci_functions(self):
        bridge = pci('0000:00:01.1', 'devices/pci0000:00', **{'class': '0xff0000'})
        endpoint = pci(parent=bridge['path'], **{'class': '0xff0000'})
        usb = record('usb', '1-1', endpoint['path'] + '/usb1/1-1')
        audio = record('audio_card', 'card0', usb['path'] + '/sound/card0')
        view = io.build_topology(capture([bridge, endpoint, usb, audio]))
        owners = {n['name']: n for n in view['nodes'] if n['kind'] == 'pci'}
        self.assertEqual(io.device_type(owners[bridge['name']])[0], 'Unknown device')
        self.assertEqual(io.device_type(owners[endpoint['name']])[0], 'USB controller')

    def test_pci_specific_class_and_combined_functions(self):
        endpoint = pci(**{'class': '0xff0000'})
        audio = record('audio_card', 'card0', endpoint['path'] + '/sound/card0')
        video = record('video_io', 'video0', endpoint['path'] + '/video4linux/video0')
        view = io.build_topology(capture([endpoint, audio, video]))
        owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
        self.assertEqual(io.device_type(owner)[0], 'Multimedia controller')
        host = record('mmc_host', 'mmc0', endpoint['path'] + '/mmc_host/mmc0')
        view = io.build_topology(capture([endpoint, audio, video, host]))
        owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
        self.assertEqual(io.device_type(owner)[0], 'Multimedia controller / SD Host controller')
        interfaces = [record('net', 'eth0', endpoint['path'] + '/net/eth0', type='1'),
                      record('net', 'wlan0', endpoint['path'] + '/net/wlan0', type='1', uevent='DEVTYPE=wlan')]
        storage = [record('scsi_host', 'host0', endpoint['path'] + '/host0'),
                   record('sas_phy', 'phy-0:0', endpoint['path'] + '/phy-0:0')]
        view = io.build_topology(capture([endpoint, *interfaces, *storage]))
        owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
        self.assertEqual(io.device_type(owner)[0], 'Network controller / Serial Attached SCSI controller')
        self.assertEqual(sum(len(evidence) for evidence in owner['functions'].values()), 4)
        endpoint['attributes']['class'] = io.fact('0x040300')
        view = io.build_topology(capture([endpoint, audio, video, host]))
        owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
        self.assertEqual(io.device_type(owner)[0], 'Audio device')

    def test_device_type_titles_preserve_acronyms_and_use_natural_case(self):
        titles = {'system': 'System', 'pci_root': 'PCI Root', 'usb': 'USB',
                  'usb_controller': 'USB controller', 'network_controller': 'Network controller',
                  'network_interface': 'Ethernet', 'input_event': 'Input event',
                  'mmc_host': 'SD/MMC host', 'mmc_card': 'SD/MMC', 'mmc_area': 'SD/MMC',
                  'ata_port': 'SATA port', 'scsi_host': 'SCSI host',
                  'scsi_target': 'SCSI target', 'scsi_device': 'SCSI device',
                  'nvme_namespace': 'NVMe namespace', 'nvme_reference': 'NVMe reference',
                  'flash': 'Flash', 'block_device': 'Block device', 'sas_phy': 'SAS PHY',
                  'sas_port': 'SAS port', 'sas_expander': 'SAS expander',
                  'unavailable_devices': 'Unavailable', 'storage_controller': 'Storage controller'}
        for kind, title in titles.items():
            self.assertEqual(io.device_type({'kind': kind, 'name': 'synthetic'})[0], title)

    def test_scsi_device_type_follows_observed_transport_ancestry(self):
        endpoint = pci()
        usb = record('usb', '1-1', endpoint['path'] + '/usb1/1-1')
        ata = record('ata_port', 'ata1', endpoint['path'] + '/ata1')
        sas = record('sas_port', 'port-0:0', endpoint['path'] + '/host0/port-0:0')
        devices = [record('scsi_device', str(index) + ':0:0:0', parent + '/target0:0:0/' + str(index) + ':0:0:0')
                   for index, parent in enumerate([usb['path'], ata['path'], sas['path'], endpoint['path'] + '/host9'])]
        view = io.build_topology(capture([endpoint, usb, ata, sas, *devices]))
        types = {n['name']: io.device_type(n)[0] for n in view['nodes'] if n['kind'] == 'scsi_device'}
        self.assertEqual(types, {'0:0:0:0': 'USB storage', '1:0:0:0': 'SATA device',
                                 '2:0:0:0': 'SAS device', '3:0:0:0': 'SCSI device'})

    def test_multimedia_io_uses_pci_and_usb_ownership(self):
        gpu = pci(**{'class': '0x030000'})
        usb = record('usb', '1-2', gpu['path'] + '/usb1/1-2', product='Camera and audio')
        connector = record('display_output', 'card0-HDMI-A-1', gpu['path'] + '/drm/card0/card0-HDMI-A-1', status='disconnected', modes='1920x1080')
        video = record('video_io', 'video0', usb['path'] + '/1-2:1.0/video4linux/video0', name='Camera')
        card = record('audio_card', 'card2', usb['path'] + '/1-2:1.1/sound/card2', id='USBaudio')
        pcms = [record('audio_pcm', 'pcmC2D0' + direction, card['path'] + '/pcmC2D0' + direction) for direction in ('p', 'c')]
        virtual = record('video_io', 'video9', 'devices/virtual/video4linux/video9', name='Virtual')
        view = io.build_topology(capture([gpu, usb, connector, video, card, *pcms, virtual]))
        nodes = {n['name']: n for n in view['nodes']}
        self.assertEqual(nodes[connector['name']]['parent'], nodes[gpu['name']]['id'])
        self.assertEqual(nodes['video0']['parent'], nodes['1-2']['id'])
        self.assertEqual(nodes['card2']['parent'], nodes['1-2']['id'])
        self.assertEqual(nodes['pcmC2D0p']['parent'], nodes['card2']['id'])
        self.assertEqual(io.device_type(nodes['pcmC2D0p'])[0], 'Audio playback')
        self.assertEqual(io.device_type(nodes['pcmC2D0c'])[0], 'Audio capture')
        self.assertEqual(io.node_title(nodes['card0-HDMI-A-1']), 'HDMI-A-1')
        self.assertNotIn('video9', nodes)
        self.assertEqual(io.device_content(nodes['video0'])['rows'][0]['text'], 'Camera')
        io_ids = {n['id'] for n in view['nodes'] if n['kind'] in
                  ('audio_card', 'audio_pcm', 'video_io', 'display_output')}
        for edge in view['edges']:
            if edge['child'] in io_ids:
                self.assertEqual(edge['kind'], 'logical')
        self.assertIn('disconnected', io.render_html(view))
        io.validate_capture(capture([gpu, usb, connector, video, card, *pcms]))

    def test_native_multimedia_owners_preserve_class_named_platform_devices(self):
        display_path = 'devices/platform/display-unit'
        sound_path = 'devices/platform/sound'
        display = record('display_output', 'card0-HDMI-A-1', display_path + '/drm/card0/card0-HDMI-A-1', status='connected')
        audio = record('audio_card', 'card1', sound_path + '/sound/card1', id='Analog')
        playback = record('audio_pcm', 'pcmC1D0p', audio['path'] + '/pcmC1D0p')
        data = capture([display, audio, playback])
        data['facts']['ancestors'] = {
            display_path: {'driver': io.fact('bus/platform/drivers/native-display'),
                           'iommu_group': io.fact('kernel/iommu_groups/5')},
            sound_path: {'driver': io.fact('bus/platform/drivers/native-audio')}}
        view = io.build_topology(data)
        nodes = {n['id']: n for n in view['nodes']}
        for kind, path, driver in [('display_output', display_path, 'native-display'),
                                   ('audio_card', sound_path, 'native-audio')]:
            child = next(n for n in view['nodes'] if n['kind'] == kind)
            owner = nodes[child['parent']]
            self.assertEqual(owner['kind'], 'multimedia_controller')
            self.assertEqual(owner['sysfs_path'], path)
            self.assertEqual(io.value(owner['driver']), driver)
        connector = next(n for n in view['nodes'] if n['kind'] == 'display_output')
        self.assertEqual(io.value(connector['iommu_group']), 5)
        self.assertIn('inherited_from', connector['iommu_group'])
        self.assertNotIn('multimedia_controller:devices/platform', nodes)
        io.render_html(view)

    def test_gpu_and_onboard_audio_remain_separate_pci_owners(self):
        gpu = pci('0000:01:00.0', **{'class': '0x030000'})
        gpu_audio = pci('0000:01:00.1', **{'class': '0x040300'})
        onboard = pci('0000:02:00.0', **{'class': '0x040300'})
        cards = [record('audio_card', 'card' + str(index), owner['path'] + '/sound/card' + str(index), id='Audio')
                 for index, owner in enumerate((gpu_audio, onboard))]
        connector = record('display_output', 'card0-DP-1', gpu['path'] + '/drm/card0/card0-DP-1')
        view = io.build_topology(capture([gpu, gpu_audio, onboard, connector, *cards]))
        nodes = {n['id']: n for n in view['nodes']}
        owners = {n['name']: nodes[n['parent']]['name'] for n in view['nodes']
                  if n['kind'] in ('display_output', 'audio_card')}
        self.assertEqual(owners, {'card0-DP-1': gpu['name'], 'card0': gpu_audio['name'], 'card1': onboard['name']})

    def test_native_pci_hosts_own_roots_and_preserve_independent_groups(self):
        host_path = 'devices/platform/100000000.host'
        first = pci('0000:00:00.0', host_path + '/pci0000:00', **{'class': '0x060400'})
        second = pci('0001:00:00.0', host_path + '/pci0001:00', **{'class': '0x060400'})
        first['links']['iommu_group'] = io.fact('kernel/iommu_groups/3')
        data = capture([first, second])
        data['facts']['ancestors'] = {host_path: {
            'driver': io.fact('bus/platform/drivers/native-pci'),
            'subsystem': io.fact('bus/platform'), 'iommu_group': io.fact('kernel/iommu_groups/7')}}
        view = io.build_topology(data)
        hosts = [n for n in view['nodes'] if n['kind'] == 'pci_controller']
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]['parent'], 'system')
        self.assertEqual(io.value(hosts[0]['driver']), 'native-pci')
        roots = [n for n in view['nodes'] if n['kind'] == 'pci_root']
        self.assertTrue(all(n['parent'] == hosts[0]['id'] for n in roots))
        self.assertTrue(all(n['iommu_group']['status'] != 'known' for n in roots))
        function = next(n for n in view['nodes'] if n['kind'] == 'pci' and n['name'] == first['name'])
        self.assertEqual(io.value(function['iommu_group']), 3)
        edges = [e for e in view['edges'] if e['child'] in {n['id'] for n in roots}]
        self.assertTrue(all(e['kind'] == 'logical' for e in edges))
        frames = io.diagram_groups(view, io.diagram_layout(view))
        self.assertIn('PCI host controller · buses', [f['label'] for f in frames])

    def test_native_controller_order_uses_numeric_mmio_not_iommu_group(self):
        pci_path = 'devices/platform/100000000.host'
        native_path = 'devices/platform/ff000000.audio'
        endpoint = pci(parent=pci_path + '/pci0000:00')
        audio = record('audio_card', 'card0', native_path + '/sound/card0', id='Test')
        data = capture([endpoint, audio])
        data['facts']['ancestors'] = {p: {'driver': io.fact('bus/platform/drivers/native'),
                                          'iommu_group': io.fact('kernel/iommu_groups/' + str(group))}
                                      for p, group in [(pci_path, 2), (native_path, 9)]}
        view = io.build_topology(data)
        top = [n['sysfs_path'] for n in view['nodes'] if n['parent'] == 'system']
        self.assertEqual(top, [native_path, pci_path])

    def test_spi_flash_uses_master_owner_as_controller_and_preserves_peripheral_driver(self):
        host = 'devices/platform/10000000.spi'
        peripherals = [host + '/spi_master/spi2/spi2.' + str(i) for i in (0, 1)]
        records = [record('mtd', 'mtd' + str(i), path + '/mtd/mtd' + str(i), name='Flash',
                          type=('nor', 'nand')[i], size='67108864', erasesize='65536', writesize='1')
                   for i, path in enumerate(peripherals)]
        flash_path = records[0]['path']
        partition_path = flash_path + '/mtd2'
        ubi_path = partition_path + '/ubi0'
        records.extend([
            record('mtd', 'mtd2', partition_path, name='Storage', type='nor', size='16777216',
                   erasesize='65536', offset='16777216'),
            record('block', 'mtdblock2', partition_path + '/mtdblock2', size='32768'),
            record('ubi_device', 'ubi0', ubi_path, eraseblock_size='65408', total_eraseblocks='256',
                   avail_eraseblocks='40', bad_peb_count='2', reserved_for_bad='8', ro_mode='1'),
            record('ubi_volume', 'ubi0_0', ubi_path + '/ubi0_0', name='kernel', type='static',
                   reserved_ebs='2', usable_eb_size='65408', data_bytes='4096'),
            record('ubi_volume', 'ubi0_4', ubi_path + '/ubi0_4', name='rootfs', type='dynamic',
                   reserved_ebs='2', usable_eb_size='65408', data_bytes='130816'),
            record('block', 'ubiblock0_4', ubi_path + '/ubi0_4/ubiblock0_4', size='8'),
        ])
        data = capture(records)
        data['facts']['ancestors'] = {
            host: {'driver': io.fact('bus/platform/drivers/native-serial'), 'subsystem': io.fact('bus/platform')},
            host + '/spi_master/spi2': {'subsystem': io.fact('class/spi_master')}}
        for path, driver in zip(peripherals, ('spi-nor', 'spi-nand')):
            data['facts']['ancestors'][path] = {'driver': io.fact('bus/spi/drivers/' + driver),
                                               'subsystem': io.fact('bus/spi')}
        view = io.build_topology(data)
        controllers = [n for n in view['nodes'] if n['kind'] == 'storage_controller']
        self.assertEqual(len(controllers), 1)
        self.assertEqual(controllers[0]['sysfs_path'], host)
        self.assertEqual(io.device_type(controllers[0])[0], 'SPI controller')
        flashes = [n for n in view['nodes'] if n['kind'] == 'flash']
        self.assertTrue(all(n['parent'] == controllers[0]['id'] for n in flashes if n['name'] != 'mtd2'))
        self.assertEqual({io.value(n['driver']) for n in flashes}, {'spi-nor', 'spi-nand'})
        flash = next(n for n in flashes if n['name'] == 'mtd0')
        partition = next(n for n in flashes if n['name'] == 'mtd2')
        block = next(n for n in view['nodes'] if n['kind'] == 'mtd_block')
        ubi = next(n for n in view['nodes'] if n['name'] == 'ubi0')
        volumes = [n for n in view['nodes'] if n['kind'] == 'ubi_volume']
        self.assertEqual(flash['block_devices'], [])
        self.assertEqual(partition['parent'], flash['id'])
        edges = {edge['child']: edge for edge in view['edges']}
        self.assertEqual(edges[flash['id']]['kind'], 'physical')
        self.assertEqual(edges[flash['id']]['current_rate']['status'], 'not_applicable')
        self.assertEqual(edges[partition['id']]['kind'], 'logical')
        self.assertEqual(edges[ubi['id']]['kind'], 'logical')
        self.assertEqual(io.identification_rows(partition),
                         ['Size: 16.00 MiB (0x1000000)', 'Offset: 16.00 MiB (0x1000000)'])
        self.assertEqual(io.identification_rows(flash),
                         ['Size: 64.00 MiB (0x4000000)', 'Eraseblock: 64.00 KiB (0x10000)',
                          'Minimum I/O: 1.00 B (0x1)'])
        self.assertEqual({io.device_type(n)[0] for n in flashes}, {'NOR Flash', 'NAND Flash', 'MTD partition'})
        self.assertNotIn('Type: nor', io.identification_rows(flash))
        self.assertEqual({block['parent'], ubi['parent']}, {partition['id']})
        self.assertTrue(all(n['parent'] == ubi['id'] for n in volumes))
        self.assertTrue(all(not n['block_devices'] for n in volumes))
        ubi_block = next(n for n in view['nodes'] if n['kind'] == 'ubi_block')
        self.assertEqual(ubi_block['parent'], next(n['id'] for n in volumes if n['name'] == 'ubi0_4'))
        self.assertEqual(ubi_block['block_devices'], ['ubiblock0_4'])
        self.assertEqual(edges[ubi_block['id']]['kind'], 'logical')
        document = io.render_html(view)
        self.assertIn('<title>UBI static volume: ubi0_0 · kernel</title>', document)
        self.assertIn('<title>UBI dynamic volume: ubi0_4 · rootfs</title>', document)
        self.assertIn('<title>UBI block: ubiblock0_4 ', document)
        self.assertEqual(io.identification_rows(ubi),
                         ['Eraseblock: 63.88 KiB (0xff80)', 'E.Blocks good: 256',
                          'E.Blocks available: 40', 'E.Blocks bad: 2', 'E.Blocks reserve: 8', 'Read only: yes'])
        self.assertEqual({n['name']: io.identification_rows(n) for n in volumes},
                         {'ubi0_0': ['Size: 127.75 KiB (0x1ff00)', 'Used: 4.00 KiB (0x1000)'],
                          'ubi0_4': ['Size: 127.75 KiB (0x1ff00)']})

    def test_negative_network_speed_is_unknown_with_live_or_unknown_carrier(self):
        for carrier in ('1', None):
            endpoint = pci()
            attrs = dict(type='1', speed='-1')
            if carrier is not None:
                attrs['carrier'] = carrier
            interface = record('net', 'eth0', endpoint['path'] + '/net/eth0', **attrs)
            view = io.build_topology(capture([endpoint, interface]))
            node = next(n for n in view['nodes'] if n['kind'] == 'network_interface')
            self.assertEqual(node['current_rate']['status'], 'unknown')

    def test_equal_aggregate_does_not_hide_different_pcie_readings(self):
        parent = pci('0000:00:01.1', 'devices/pci0000:00', current_link_speed='8 GT/s', current_link_width='2')
        child = pci(current_link_speed='16 GT/s', current_link_width='1')
        view = io.build_topology(capture([parent, child], services=['0000:00:01.1:pcie001']))
        edge = next(e for e in view['edges'] if e['kind'] == 'physical')
        self.assertEqual(edge['current_rate']['status'], 'unknown')
        self.assertIn('inconsistent', edge)
        self.assertIn('ends disagree', io.render_html(view))

    def test_pcie_register_provenance_and_text_disagreement(self):
        device = pci(max_link_speed='16 GT/s', max_link_width='16')
        device['attributes']['config'] = test_core.InterpretationTests().config()
        info = io.pcie_info(device, capture(root=True))
        self.assertEqual(io.value(info['maximum_speed_gtps']), 16)
        decoded = info['decoded']['maximum_speed_gtps']
        self.assertEqual(decoded['register'], 'Link Capabilities')
        self.assertEqual(decoded['offset'], 0x4c)
        self.assertEqual(io.value(decoded), 8)
        self.assertIn('maximum_speed_gtps', info['disagreements'])
        device['attributes']['max_link_speed'] = io.unavailable()
        self.assertEqual(io.pcie_info(device, capture(root=True))['maximum_speed_gtps']['register'], 'Link Capabilities')
        config = device['attributes']['config']
        raw = bytearray(base64.b64decode(config['value']))
        raw[0x6c:0x70] = (1 << 4).to_bytes(4, 'little')
        config['value'] = base64.b64encode(raw).decode()
        decoded = io.pcie_info(device, capture(root=True))['maximum_speed_gtps']
        self.assertEqual(io.value(decoded), 16)
        self.assertEqual(decoded['register'], 'Link Capabilities 2')
        self.assertEqual(decoded['offset'], 0x6c)

    def test_denied_enumeration_is_visible_and_links_to_details(self):
        with tempfile.TemporaryDirectory() as directory:
            fs = io.Sysfs(directory)
            (Path(directory) / 'bus/usb/devices').mkdir(parents=True)
            with patch('os.listdir', side_effect=PermissionError(errno.EACCES, 'enumeration denied')):
                self.assertEqual(fs.entries('bus/usb/devices'), [])
            self.assertEqual(fs.errors[0]['operation'], 'enumerate')
            data = capture(root=True)
            data['facts']['errors'] = fs.errors
        view = io.build_topology(data)
        placeholder = next(n for n in view['nodes'] if n['kind'] == 'unavailable_devices')
        self.assertEqual(placeholder['parent'], 'system')
        self.assertIn('Unavailable due to permission', placeholder['label'])
        document = io.render_html(view)
        self.assertIn('bus/usb/devices', document)
        self.assertIn('enumeration denied', document)
        self.assertIn('data-detail-node=', document)
        self.assertNotIn(io.ROOTLESS_WARNING, document)

    def test_old_capture_errors_and_attribute_denials_reach_html(self):
        endpoint = pci()
        usb = record('usb', 'usb1', endpoint['path'] + '/usb1', idProduct='0003')
        usb['attributes']['idVendor'] = io.unavailable('permission_denied', ['bus/usb/devices/usb1/idVendor'])
        data = capture([endpoint, usb], root=True)
        data['facts']['errors'] = [io.unavailable('read_error', ['class/net'], error='I/O failure')]
        view = io.build_topology(data)
        node = next(n for n in view['nodes'] if n['kind'] == 'usb')
        self.assertEqual(node['parent'], next(n['id'] for n in view['nodes'] if n['kind'] == 'pci'))
        document = io.render_html(view)
        self.assertIn('Unavailable due to permission:0003', document)
        self.assertIn('I/O failure', document)
        self.assertIn('class/net', document)

    def test_usb_interface_is_details_not_an_extra_physical_device(self):
        usb = record('usb', 'usb1', 'devices/platform/xhci/usb1', idVendor='1d6b', idProduct='0003')
        interface = record('usb', '1-1:1.0', usb['path'] + '/1-1:1.0')
        view = io.build_topology(capture([usb, interface]))
        physical = [n for n in view['nodes'] if n['kind'] == 'usb']
        self.assertEqual(len(physical), 1)
        self.assertEqual(physical[0]['interfaces'][0]['name'], interface['name'])

    def test_capture_rejects_bad_metadata_binary_and_incomplete_records(self):
        good = capture([pci()])
        good['facts']['records'][0]['attributes']['config'] = test_core.InterpretationTests().config()
        mutations = [lambda d: d.update(captured_at='tomorrow'),
                     lambda d: d.update(captured_at='2026-11-24T00:00:00'),
                     lambda d: d['facts']['records'][0]['attributes'].update(config=io.fact('!bad!')),
                     lambda d: d['facts']['records'][0]['attributes']['config'].update(bytes_read=999),
                     lambda d: d['facts']['records'][0]['attributes']['config'].update(reported_size=-1),
                     lambda d: d['facts']['records'][0]['attributes'].clear(),
                     lambda d: d['facts']['records'][0].update(alias='/sys/bus/pci'),
                     lambda d: d['facts'].update(ancestors={'../escape': {}})]
        for mutate in mutations:
            bad = copy.deepcopy(good)
            mutate(bad)
            with self.subTest(capture=bad), self.assertRaises(ValueError):
                io.decode_capture(json.dumps(bad))
        self.assertEqual(io.decode_capture(json.dumps(good)), good)

    def test_identify_model_is_visible_when_scsi_model_is_missing(self):
        words = [0] * 256
        raw = b'IDENTIFY MODEL'.ljust(40, b' ')
        words[27:47] = [int.from_bytes(raw[i:i+2], 'big') for i in range(0, 40, 2)]
        path = 'devices/platform/sata/ata1'
        lun = path + '/host0/target0:0:0/0:0:0:0'
        view = io.build_topology(capture([
            record('ata_port', 'ata1', path),
            record('ata_device', 'dev1.0', path + '/dev1.0', id=' '.join(f'{w:04x}' for w in words)),
            record('scsi_device', '0:0:0:0', lun)]))
        node = next(n for n in view['nodes'] if n['kind'] == 'scsi_device')
        self.assertIn('Model: IDENTIFY MODEL', io.identification_rows(node))

    def test_sata_replay_retains_scsi_hierarchy_and_link_rate(self):
        controller = 'devices/platform/sata'
        port = controller + '/ata1'
        host = port + '/host0'
        target = host + '/target0:0:0'
        device = target + '/0:0:0:0'
        empty_port = controller + '/ata2'
        empty_host = empty_port + '/host1'
        records = [
            record('ata_port', 'ata1', port + '/ata_port/ata1'),
            record('ata_port', 'ata2', empty_port + '/ata_port/ata2'),
            record('ata_link', 'link1', port + '/link1/ata_link/link1',
                   sata_spd='3.0 Gbps', hw_sata_spd_limit='6.0 Gbps'),
            record('scsi_host', 'host0', host + '/scsi_host/host0'),
            record('scsi_host', 'host1', empty_host + '/scsi_host/host1'),
            record('scsi_device', '0:0:0:0', device + '/scsi_device/0:0:0:0'),
            record('block', 'sda', device + '/block/sda', size='2097152'),
        ]
        result = subprocess.run(['./iotree.py', '--replay', '/dev/stdin'],
                                input=json.dumps(capture(records)), text=True,
                                capture_output=True, timeout=15, check=True)
        payload = re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                            result.stdout, re.S)
        diagram = json.loads(payload[1])
        nodes = {node['sysfs_path']: node for node in diagram['nodes']}
        edges = {edge['child']: edge for edge in diagram['edges']}
        for parent_path, child_path, kind in (
            (port, host, 'scsi_host'), (host, target, 'scsi_target'),
            (empty_port, empty_host, 'scsi_host'), (target, device, 'scsi_device'),
        ):
            child = nodes[child_path]
            self.assertEqual(child['kind'], kind)
            self.assertEqual(child['parent'], nodes[parent_path]['id'])
            self.assertEqual(edges[child['id']]['kind'], 'physical' if child_path == device else 'logical')
        self.assertFalse(any(node['parent'] == nodes[empty_host]['id'] for node in diagram['nodes']))
        link = edges[nodes[device]['id']]
        self.assertEqual(link['current_rate']['value'], 3_000_000_000)
        self.assertEqual(link['parent_max_rate']['value'], 6_000_000_000)
        self.assertIn('>3 Gb/s</tspan>', result.stdout)
        self.assertIn('/dev/sda: 1.00 GiB', result.stdout)

    def test_scsi_replay_omits_unavailable_rate_from_physical_device_edge(self):
        controller = pci(current_link_speed='8 GT/s PCIe', current_link_width='4')
        host = controller['path'] + '/host0'
        target = host + '/target0:0:0'
        device = target + '/0:0:0:0'
        records = [controller, record('scsi_host', 'host0', host),
                   record('scsi_device', '0:0:0:0', device)]
        result = subprocess.run(['./iotree.py', '--replay', '/dev/stdin'],
                                input=json.dumps(capture(records)), text=True,
                                capture_output=True, timeout=15, check=True)
        payload = re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                            result.stdout, re.S)
        diagram = json.loads(payload[1])
        target_id = 'scsi_target:' + target
        device_id = 'scsi_device:' + device
        edges = {edge['child']: edge for edge in diagram['edges']}
        self.assertEqual(edges[target_id]['kind'], 'logical')
        self.assertEqual(edges[device_id]['parent'], target_id)
        self.assertEqual(edges[device_id]['kind'], 'physical')
        self.assertEqual(edges[device_id]['current_rate']['status'], 'not_exposed')
        connection = re.search(r'data-child="' + re.escape(device_id) + r'"[^>]*>(.*?)</g>',
                               result.stdout, re.S)
        self.assertNotIn('stroke-dasharray', connection[1])
        self.assertNotIn('<tspan', connection[1])

    def test_rootless_warning_stays_in_info_dialog(self):
        document = io.render_html(io.build_topology(capture()))
        self.assertEqual(document.count(io.ROOTLESS_WARNING), 1)
        self.assertIn(io.ROOTLESS_WARNING, document[:document.index('</dialog>')])
        self.assertNotIn(io.ROOTLESS_WARNING, document[document.index('</dialog>'):])
        self.assertNotIn('rootless-banner', document)

    def test_mmc_card_type_names_hardware_areas_and_enclosure(self):
        for card_type, expected in [('SD', 'SD'), ('MMC', 'MMC'), ('SDIO', 'SDIO'),
                                    ('SDcombo', 'SDcombo'), ('unexpected', 'SD/MMC'),
                                    (None, 'SD/MMC')]:
            with self.subTest(card_type=card_type):
                host = record('mmc_host', 'mmc0', 'devices/platform/controller/mmc_host/mmc0')
                card = record('mmc_card', 'mmc0:0001', host['path'] + '/mmc0:0001', name='Card')
                card['attributes']['type'] = (io.fact(card_type) if card_type is not None
                                               else io.unavailable('permission_denied'))
                user = record('block', 'mmcblk0', card['path'] + '/block/mmcblk0', size='4096')
                boot = record('block', 'mmcblk0boot0', user['path'] + '/mmcblk0boot0', size='128')
                rpmb = record('mmc_rpmb', 'mmcblk0rpmb', card['path'] + '/mmcblk0rpmb', dev='244:0')
                records = [host, card, user] if card_type in ('SD', 'SDIO', 'SDcombo') else [host, card, user, boot, rpmb]
                view = io.build_topology(capture(records))
                storage = [n for n in view['nodes'] if n['kind'] in ('mmc_card', 'mmc_area')]
                self.assertEqual(len(storage), len(records) - 1)
                self.assertTrue(all(io.device_type(n)[0] == expected for n in storage))
                self.assertTrue(all(io.device_type(n)[1] == 'card' for n in storage))
                frames = io.diagram_groups(view, io.diagram_layout(view))
                enclosure = expected + ' card · ' + ('storage' if card_type == 'SD' else 'hardware areas')
                self.assertIn(enclosure, [f['label'] for f in frames])
                controller = next(n for n in view['nodes'] if n['kind'] == 'storage_controller')
                self.assertEqual(io.device_type(controller)[0], 'SD/MMC controller')
                io.render_html(view)

    def test_sd_mmc_display_order(self):
        self.assertEqual(io.device_type({'kind': 'mmc_host'})[0], 'SD/MMC host')

    def test_sas_devices_rates_and_explicit_lane_membership(self):
        path = 'devices/platform/sas/host0'
        host = record('scsi_host', 'host0', path)
        portpath = path + '/port-0:0'
        port = record('sas_port', 'port-0:0', portpath + '/sas_port/port-0:0')
        phys = [record('sas_phy', f'phy-0:{i}', path + f'/phy-0:{i}/sas_phy/phy-0:{i}',
                       negotiated_linkrate='12.0 Gbit', maximum_linkrate_hw='22.5 Gbit') for i in range(2)]
        for i, phy in enumerate(phys):
            port['links'][f'phy-0:{i}'] = io.fact(phy['path'].split('/sas_phy/')[0])
        expander = record('sas_expander', 'expander-0:0', portpath + '/expander-0:0')
        lun = record('scsi_device', '0:0:0:0', expander['path'] + '/target0:0:0/0:0:0:0')
        view = io.build_topology(capture([host, port, *phys, expander, lun]))
        byname = {n['name']: n for n in view['nodes']}
        self.assertEqual(io.value(byname[port['name']]['current_rate']), 24_000_000_000)
        self.assertEqual(io.value(byname[port['name']]['max_rate']), 45_000_000_000)
        target = next(n for n in view['nodes'] if n['kind'] == 'scsi_target')
        self.assertEqual(target['parent'], byname[expander['name']]['id'])
        self.assertEqual(byname[phys[0]['name']]['parent'], byname[port['name']]['id'])
        self.assertIn('24 Gb/s', io.render_html(view))
        port['links'] = {}
        view = io.build_topology(capture([host, port, *phys]))
        portnode = next(n for n in view['nodes'] if n['kind'] == 'sas_port')
        self.assertEqual(portnode['current_rate']['status'], 'not_exposed')

    def test_sas_collection_retains_port_phy_links_and_raw_rates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host = root / 'devices/platform/sas/host0'
            port = host / 'port-0:0'
            phy = host / 'phy-0:0'
            for kind, name, native in [('sas_port', 'port-0:0', port), ('sas_phy', 'phy-0:0', phy)]:
                target = native / kind / name
                target.mkdir(parents=True)
                index = root / 'class' / kind
                index.mkdir(parents=True)
                (index / name).symlink_to(target)
            (port / 'phy-0:0').symlink_to('../phy-0:0')
            (phy / 'sas_phy/phy-0:0/negotiated_linkrate').write_text('12.0 Gbit\n')
            empty_ids = root / 'empty.ids'
            empty_ids.write_text('')
            data = io.collect(root, str(empty_ids), str(empty_ids))
        data = io.decode_capture(json.dumps(data))
        raw_port = next(r for r in data['facts']['records'] if r['kind'] == 'sas_port')
        self.assertEqual(io.value(raw_port['links']['phy-0:0']), 'devices/platform/sas/host0/phy-0:0')
        view = io.build_topology(data)
        node = next(n for n in view['nodes'] if n['kind'] == 'sas_port')
        self.assertEqual(io.value(node['current_rate']), 12_000_000_000)

    def test_ungrouped_sas_phy_rates_and_partial_port_limits_stay_visible(self):
        phy = record('sas_phy', 'phy-0:0', 'devices/platform/sas/host0/phy-0:0',
                     negotiated_linkrate='12.0 Gbit', maximum_linkrate_hw='22.5 Gbit')
        view = io.build_topology(capture([phy]))
        node = next(n for n in view['nodes'] if n['kind'] == 'sas_phy')
        self.assertIn('Current: 12 Gb/s', io.identification_rows(node))
        self.assertIn('Max: 22.5 Gb/s', io.identification_rows(node))
        port = record('sas_port', 'port-0:0', 'devices/platform/sas/host0/port-0:0')
        port['links']['phy-0:0'] = io.fact(phy['path'])
        phy['attributes']['maximum_linkrate_hw'] = io.unavailable('permission_denied', ['sas/max'])
        view = io.build_topology(capture([port, phy]))
        node = next(n for n in view['nodes'] if n['kind'] == 'sas_port')
        self.assertEqual(io.value(node['current_rate']), 12_000_000_000)
        self.assertEqual(node['max_rate']['status'], 'permission_denied')
        self.assertIn('Max: Unavailable due to permission', io.identification_rows(node))

    def test_denied_enumeration_uses_known_parent(self):
        endpoint = pci()
        data = capture([endpoint])
        data['facts']['errors'] = [io.unavailable('permission_denied', [endpoint['path'] + '/children'],
                                                operation='enumerate', errno=13)]
        view = io.build_topology(data)
        placeholder = next(n for n in view['nodes'] if n['kind'] == 'unavailable_devices')
        self.assertEqual(placeholder['parent'], next(n['id'] for n in view['nodes'] if n['kind'] == 'pci'))

    def test_shared_nvme_namespaces_have_canonical_and_local_reference_rows(self):
        devices = [pci('0000:02:00.0', 'devices/pci0000:00'), pci('0000:01:00.0', 'devices/pci0000:00')]
        records = []
        for i, endpoint in enumerate(devices):
            endpoint['links']['iommu_group'] = io.fact(f'kernel/iommu_groups/{10+i}')
            controller = record('nvme', f'nvme{i}', endpoint['path'] + f'/nvme/nvme{i}', subsysnqn='nqn.shared')
            block = record('block', f'nvme{i}n1', controller['path'] + f'/nvme{i}n1', nsid='1', uuid='1234', size='100')
            records += [endpoint, controller, block]
        subsystem = record('nvme_subsystem', 'nvme-subsys0', 'devices/virtual/nvme-subsystem/nvme-subsys0', subsysnqn='nqn.shared')
        head = record('block', 'nvme9n1', subsystem['path'] + '/nvme9n1', nsid='1', uuid='1234', size='100')
        view = io.build_topology(capture([*records, subsystem, head]))
        canonical = [n for n in view['nodes'] if n['kind'] == 'nvme_namespace']
        refs = [n for n in view['nodes'] if n['kind'] == 'nvme_reference']
        self.assertEqual(len(canonical), 1)
        self.assertEqual(len(refs), 1)
        self.assertTrue(canonical[0]['parent'].endswith(devices[1]['path']))
        self.assertEqual(set(canonical[0]['block_devices']), {'nvme0n1', 'nvme1n1', 'nvme9n1'})
        self.assertEqual(refs[0]['reference_to'], canonical[0]['id'])
        self.assertEqual(io.value(refs[0]['iommu_group']), 10)
        self.assertEqual(len(canonical[0]['namespace_observations']), 3)
        self.assertIn('NVMe', io.render_html(view))
        records[4]['attributes']['subsysnqn'] = io.fact('nqn.unrelated')
        view = io.build_topology(capture(records))
        self.assertEqual(sum(n['kind'] == 'nvme_namespace' for n in view['nodes']), 2)

    def test_nvme_distinct_namespace_ids_remain_separate_and_isolated_head_is_hidden(self):
        endpoint = pci()
        controller = record('nvme', 'nvme0', endpoint['path'] + '/nvme/nvme0', subsysnqn='nqn.test')
        namespaces = [record('block', f'nvme0n{i}', controller['path'] + f'/nvme0n{i}', nsid=str(i), size='100')
                      for i in (1, 2)]
        head = record('block', 'nvme9n1', 'devices/virtual/nvme-subsystem/nvme-subsys9/nvme9n1', nsid='1', size='100')
        view = io.build_topology(capture([endpoint, controller, *namespaces, head]))
        nodes = [n for n in view['nodes'] if n['kind'] == 'nvme_namespace']
        self.assertEqual({n['name'] for n in nodes}, {'nvme0n1', 'nvme0n2'})
        self.assertTrue(all(e['kind'] == 'logical' for e in view['edges'] if e['child'] in {n['id'] for n in nodes}))

    def test_conflicting_nvme_identifiers_do_not_merge(self):
        records = []
        for i in (1, 2):
            endpoint = pci(f'0000:0{i}:00.0', 'devices/pci0000:00')
            controller = record('nvme', f'nvme{i}', endpoint['path'] + f'/nvme/nvme{i}', subsysnqn='nqn.test')
            block = record('block', f'nvme{i}n1', controller['path'] + f'/nvme{i}n1', nsid='1', uuid=f'id-{i}', size='100')
            records.extend([endpoint, controller, block])
        view = io.build_topology(capture(records))
        self.assertEqual(sum(n['kind'] == 'nvme_namespace' for n in view['nodes']), 2)

    def test_nvme_alias_errors_keep_their_local_owner_after_merging(self):
        endpoint = pci()
        controller = record('nvme', 'nvme0', endpoint['path'] + '/nvme/nvme0', subsysnqn='nqn.test')
        blocks = [record('block', f'nvme0n{i}', controller['path'] + f'/nvme0n{i}', nsid='1', size='100') for i in (1, 2)]
        data = capture([endpoint, controller, *blocks])
        data['facts']['errors'] = [io.unavailable('permission_denied', [blocks[1]['path'] + '/children'], operation='enumerate')]
        view = io.build_topology(data)
        namespace = next(n for n in view['nodes'] if n['kind'] == 'nvme_namespace')
        placeholder = next(n for n in view['nodes'] if n['kind'] == 'unavailable_devices')
        self.assertEqual(placeholder['parent'], namespace['id'])

    @unittest.skipUnless(shutil.which('node'), 'optional embedded UI check requires Node.js')
    def test_info_opens_on_entry_only_for_warnings_and_diagnostics(self):
        for root, status, expected in [(True, None, False), (False, None, True),
                                       (True, 'permission_denied', True), (True, 'read_error', True),
                                       (True, 'device_gone', True), (True, 'not_exposed', False)]:
            with self.subTest(root=root, status=status):
                data = capture(root=root)
                if status:
                    data['facts']['errors'] = [io.unavailable(status, ['source/query'])]
                document = io.render_html(io.build_topology(data))
                payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
                result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                        input=json.dumps({'data': payload, 'script': io.JS,
                                                          'entryOnly': True, 'expectInfo': expected}),
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('node'), 'optional embedded UI check requires Node.js')
    def test_embedded_ui_collapse_search_and_dialog_interactions(self):
        endpoint = pci()
        usb = record('usb', 'usb1', endpoint['path'] + '/usb1', idVendor='1234', product='Needle disk')
        usb['attributes']['speed'] = io.unavailable('read_error', ['usb/speed'])
        usb['attributes']['serial'] = io.unavailable('permission_denied', ['usb/serial'])
        view = io.build_topology(capture([endpoint, usb]))
        view['collection_errors'] = [io.unavailable('read_error', ['class/net/lo/speed', 'class/net/lo/duplex'])]
        document = io.render_html(view)
        payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
        result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                input=json.dumps({'data': payload, 'script': io.JS}),
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
