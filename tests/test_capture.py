import base64
import copy
from io import StringIO
import json
import logging
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import iotree
from tests.test_core import capture, pci, record


class CaptureTests(unittest.TestCase):
    def test_block_collection_selects_observations_from_exposed_entries(self):
        original = iotree.Sysfs.read
        reads = []

        def read(fs, relative, binary=False):
            reads.append(relative)
            return original(fs, relative, binary)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'class/block').mkdir(parents=True)
            for name, path, attrs in [
                    ('dm-0', 'devices/virtual/block/dm-0',
                     {'dm/name': 'pool-root', 'dm/uuid': 'LVM-' + 'a' * 64}),
                    ('disk0', 'devices/controller/block/disk0', {}),
                    ('disk01', 'devices/controller/block/disk0/disk01', {'partition': '1', 'start': '2048'}),
                    ('nvme0n1', 'devices/controller/nvme/nvme0/nvme0n1', {'nsid': '1', 'uuid': 'namespace-id'})]:
                node = root / path
                node.mkdir(parents=True)
                (root / 'class/block' / name).symlink_to(node)
                for key, raw in dict(size='8192', ro='0', **attrs).items():
                    file = node / key
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text(raw)
            with patch.object(iotree.Sysfs, 'read', read):
                data = iotree.collect(directory)
        records = {r['name']: r for r in data['facts']['records']}
        self.assertEqual(set(records['dm-0']['attributes']),
                         {'size', 'ro', 'queue/logical_block_size', 'dev', 'dm/name', 'dm/uuid'})
        self.assertEqual(records['dm-0']['links'], {})
        self.assertNotIn('class/block/dm-0/start', reads)
        self.assertNotIn('class/block/dm-0/nsid', reads)
        self.assertEqual(iotree.value(records['disk01']['attributes']['start']), '2048')
        self.assertEqual(iotree.value(records['nvme0n1']['attributes']['uuid']), 'namespace-id')
        self.assertNotIn('start', records['disk0']['attributes'])
        self.assertNotIn('dm/name', records['disk0']['attributes'])
        iotree.validate_capture(data)

    def test_cached_sysfs_prefix_preserves_symlink_parent_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices/controller/net/eth0').mkdir(parents=True)
            (root / 'class/net').mkdir(parents=True)
            (root / 'class/net/eth0').symlink_to('../../devices/controller/net/eth0')
            fs = iotree.Sysfs(directory)
            self.assertEqual(fs.resolve('class/net/eth0'), 'devices/controller/net/eth0')
            original = iotree.os.readlink
            with patch.object(iotree.os, 'readlink', wraps=original) as readlink:
                self.assertEqual(fs.resolve('class/net/eth0/..'), 'devices/controller/net')
                self.assertEqual(readlink.call_count, 0)
            missing = fs.read('class/net/eth0/type')
            self.assertEqual(missing['status'], 'not_exposed')
            (root / 'devices/controller/net/eth0/type').write_text('1')
            # Path failures remain retryable; attribute reads have their own cache.
            self.assertEqual(fs.resolve('class/net/eth0/type'), 'devices/controller/net/eth0/type')

    def test_parallel_records_merge_in_index_order_with_local_errors(self):
        barrier = threading.Barrier(2)
        second_done = threading.Event()
        original = iotree.Sysfs.read

        def read(fs, relative, binary=False):
            if relative.endswith('/type'):
                barrier.wait(timeout=5)
                if '/eth0/' in relative:
                    self.assertTrue(second_done.wait(timeout=5))
                fs.errors.append(iotree.unavailable('read_error', [relative]))
                if '/eth1/' in relative:
                    second_done.set()
            return original(fs, relative, binary)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices').mkdir()
            for name in ('eth0', 'eth1'):
                node = root / 'class/net' / name
                node.mkdir(parents=True)
                (node / 'type').write_text('1')
            with patch.object(iotree.Sysfs, 'read', read):
                data = iotree.collect(directory)
        self.assertEqual([r['name'] for r in data['facts']['records']], ['eth0', 'eth1'])
        self.assertEqual([e['sources'] for e in data['facts']['errors']],
                         [['class/net/eth0/type'], ['class/net/eth1/type']])
        iotree.validate_capture(data)

    def invoke(self, args):
        stdout, stderr = StringIO(), StringIO()
        handler = logging.StreamHandler(stderr)
        handler.setFormatter(logging.Formatter('%(levelname)s: %(message)s'))
        iotree.LOGGER.addHandler(handler)
        try:
            with patch('sys.stdout', stdout), patch('sys.stderr', stderr):
                code = iotree.main(args)
        finally:
            iotree.LOGGER.removeHandler(handler)
            handler.close()
        return code, stdout.getvalue(), stderr.getvalue()

    def test_input_event_collection_reads_parent_identity_and_event_device(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / 'devices/usb1/1-2/input/input7'
            event = device / 'event2'
            event.mkdir(parents=True)
            (device / 'id').mkdir()
            (device / 'name').write_text('USB keyboard')
            (device / 'id/bustype').write_text('0003')
            (event / 'dev').write_text('13:66')
            (event / 'device').symlink_to('..')
            index = root / 'class/input'
            index.mkdir(parents=True)
            (index / 'event2').symlink_to('../../devices/usb1/1-2/input/input7/event2')
            (index / 'input7').symlink_to('../../devices/usb1/1-2/input/input7')
            data = iotree.collect(directory)
        records = data['facts']['records']
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['kind'], 'input_event')
        self.assertEqual(records[0]['attributes']['name']['value'], 'USB keyboard')
        self.assertEqual(records[0]['attributes']['dev']['value'], '13:66')
        self.assertEqual(records[0]['attributes']['name']['sources'], ['class/input/event2/device/name'])
        iotree.validate_capture(data)

    def test_multimedia_indexes_filter_administrative_nodes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices').mkdir()
            for index, entries in {
                    'drm': {'card0': {}, 'renderD128': {}, 'card0-HDMI-A-1': {'status': 'connected'}},
                    'sound': {'card0': {'id': 'TestAudio'}, 'pcmC0D0p': {'dev': '116:0'},
                              'pcmC0D0c': {'dev': '116:1'}, 'controlC0': {}, 'timer': {}},
                    'video4linux': {'video0': {'name': 'TestVideo'}}}.items():
                base = root / 'class' / index
                base.mkdir(parents=True)
                for name, attributes in entries.items():
                    node = base / name
                    node.mkdir()
                    for key, text in attributes.items():
                        (node / key).write_text(text)
            (root / 'class/drm/version').write_text('1.0')
            data = iotree.collect(directory)
        self.assertEqual({(r['kind'], r['name']) for r in data['facts']['records']},
                         {('display_output', 'card0-HDMI-A-1'), ('audio_card', 'card0'),
                          ('audio_pcm', 'pcmC0D0p'), ('audio_pcm', 'pcmC0D0c'), ('video_io', 'video0')})
        iotree.validate_capture(data)

    def test_network_index_control_files_are_not_interfaces(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices').mkdir()
            (root / 'class/net/eth0').mkdir(parents=True)
            (root / 'class/net/eth0/type').write_text('1')
            (root / 'class/net/bonding_masters').write_text('')
            data = iotree.collect(directory)
        self.assertEqual([r['name'] for r in data['facts']['records']], ['eth0'])
        self.assertFalse(any('bonding_masters' in source
                             for error in data['facts']['errors'] for source in error['sources']))

    def test_sysfs_mount_discovery(self):
        mounts = (
            '1 0 0:1 / /proc rw - proc proc rw\n'
            '2 0 0:2 /devices /partial rw - sysfs sysfs rw\n'
            '3 0 0:2 / /kernel\\040tree\\134mount rw shared:1 - sysfs sysfs rw\n'
            '4 0 0:2 / /sys rw - sysfs sysfs rw\n')
        with patch.object(Path, 'read_text', return_value=mounts):
            self.assertEqual(iotree.discover_sysfs_mount(), '/kernel tree\\mount')
        with patch.object(Path, 'read_text', return_value=''):
            code, stdout, stderr = self.invoke(['--capture'])
        self.assertEqual(code, 1)
        self.assertEqual(stdout, '')
        self.assertIn('No complete sysfs mount', stderr)
        with patch.object(Path, 'read_text', side_effect=PermissionError('mountinfo denied')):
            with self.assertRaises(PermissionError):
                iotree.discover_sysfs_mount()

    def test_explicit_sysfs_mount_bypasses_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'devices').mkdir()
            with patch.object(iotree, 'discover_sysfs_mount', side_effect=AssertionError('discovered')):
                code, stdout, stderr = self.invoke([
                    '--sysfs', directory, '--capture'])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(iotree.decode_capture(stdout)['facts']['records'], [])

    def test_collection_target_defaults_to_hostname_with_localhost_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'devices').mkdir()
            for hostname in ('machine.example', '', 'invalid hostname'):
                with self.subTest(hostname=hostname), patch.object(iotree.platform, 'node', return_value=hostname):
                    data = iotree.collect(directory)
                    self.assertEqual(data['target'], 'machine.example' if hostname == 'machine.example' else 'localhost')
                    iotree.validate_capture(data)
            with patch.object(iotree.platform, 'node', side_effect=OSError('hostname unavailable')):
                data = iotree.collect(directory)
                self.assertEqual(data['target'], 'localhost')
                self.assertNotIn('host', data)
                iotree.validate_capture(data)
            with patch.object(iotree.platform, 'node', side_effect=AssertionError('hostname lookup')):
                self.assertEqual(iotree.collect(directory, target='explicit-host')['target'], 'explicit-host')
                with self.assertRaises(ValueError):
                    iotree.collect(directory, target='')

    def test_default_collection_uses_discovered_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'devices').mkdir()
            with patch.object(iotree, 'discover_sysfs_mount', return_value=directory) as discover, \
                    patch.object(iotree, 'discover_devtmpfs_mount', return_value=directory) as devices, \
                    patch.object(iotree, 'lvm_report', return_value=iotree.unavailable()):
                data = iotree.collect()
        discover.assert_called_once_with()
        devices.assert_called_once_with()
        self.assertEqual(data['facts']['records'], [])

    def test_device_root_option_reaches_collection(self):
        with patch.object(iotree, 'collect', return_value=capture()) as collect:
            code, stdout, stderr = self.invoke(['--capture', '--devtmpfs', '/device-nodes'])
        self.assertEqual(code, 0, stderr)
        collect.assert_called_once_with(None, None, None, target=None, devtmpfs='/device-nodes',
                                       netns=None, system_bus=None, udev=None)
        iotree.decode_capture(stdout)

    def test_replay_labels_virtio_block_by_kernel_ancestry(self):
        controller = pci()
        path = controller['path']
        disk = record('block', 'disk0', path + '/virtio2/block/disk0', size='8192')
        other_disk = record('block', 'vda', path + '/block/vda', size='8192')
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / 'capture.json'
            saved.write_text(json.dumps(capture([controller, disk, other_disk])))
            code, html, stderr = self.invoke(['--replay', str(saved)])
        self.assertEqual(code, 0, stderr)
        self.assertIn('<title>VirtIO block: disk0 ', html)
        self.assertIn('<title>Block device: vda ', html)

    def test_block_signature_from_selected_udev_root_survives_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            disk = root / 'sys/devices/controller/block/disk0'
            partition = disk / 'disk0p1'
            partition.mkdir(parents=True)
            flash = root / 'sys/devices/controller/mtd/mtd0/mtdblock0'
            flash.mkdir(parents=True)
            index = root / 'sys/class/block'
            index.mkdir(parents=True)
            for node, attributes in (
                    (disk, {'size': '8192', 'ro': '0', 'dev': '8:0', 'queue/logical_block_size': '512'}),
                    (partition, {'size': '4096', 'ro': '0', 'dev': '8:1', 'partition': '1', 'start': '2048'}),
                    (flash, {'size': '32768', 'ro': '0', 'dev': '31:0'})):
                (index / node.name).symlink_to(node)
                for name, content in attributes.items():
                    field = node / name
                    field.parent.mkdir(parents=True, exist_ok=True)
                    field.write_text(content)
            (root / 'nodes').mkdir()
            database = root / 'udev-runtime/data'
            database.mkdir(parents=True)
            (database / 'b8:0').write_text('E:ID_PART_TABLE_TYPE=gpt\n')
            (database / 'b8:1').write_text('E:ID_FS_TYPE=ext4\nE:ID_FS_UUID=ignored\n')

            with patch.object(iotree, 'route_links', return_value=[]), \
                    patch.object(iotree, 'lvm_report', return_value=iotree.unavailable()):
                code, stdout, stderr = self.invoke([
                    '--capture', '--sysfs', str(root / 'sys'), '--devtmpfs', str(root / 'nodes'),
                    '--udev', str(database.parent)])
            self.assertEqual(code, 0, stderr)
            records = {r['name']: r for r in json.loads(stdout)['facts']['records']}
            self.assertIn('blkid/TYPE', records['disk0']['attributes'])
            self.assertEqual(records['mtdblock0']['attributes']['udev/ID_FS_TYPE']['status'], 'not_exposed')
            self.assertNotIn('blkid/TYPE', records['mtdblock0']['attributes'])
            self.assertEqual(records['disk0p1']['attributes']['udev/ID_FS_TYPE']['value'], 'ext4')
            self.assertNotIn('ignored', stdout)
            saved = root / 'capture.json'
            saved.write_text(stdout)
            (database / 'b8:1').write_text('E:ID_FS_TYPE=xfs\n')
            code, html, stderr = self.invoke(['--replay', str(saved)])
            self.assertEqual(code, 0, stderr)
            partition_line = 'p1(8,1,ext4): 2.00MiB/4096@1.00MiB/2048'
            disk_line = '/dev/disk0(8,0): 4.00MiB=8192*512'
            self.assertIn(f'>{partition_line}</title>{partition_line}</text>', html)
            self.assertIn(f'>{disk_line}</title>{disk_line}</text>', html)

    def test_namespace_and_bus_options_reach_collection(self):
        with patch.object(iotree, 'collect', return_value=capture()) as collect:
            code, stdout, stderr = self.invoke([
                '--capture', '--netns', '/named-namespaces', '--system-bus', '/bus/system'])
        self.assertEqual(code, 0, stderr)
        collect.assert_called_once_with(None, None, None, target=None, devtmpfs=None,
                                       netns='/named-namespaces', system_bus='/bus/system', udev=None)
        iotree.decode_capture(stdout)

    def test_repeated_id_options_preserve_order_and_take_one_path(self):
        data = capture([pci()])
        with patch.object(iotree, 'collect', return_value=data) as collect:
            code, stdout, stderr = self.invoke([
                '--pci-ids', 'pci-first', '--usb-ids', 'usb-first',
                '--pci-ids', 'pci-second', '--usb-ids', 'usb-second',
                '--capture'])
        self.assertEqual(code, 0, stderr)
        collect.assert_called_once_with(
            None, ['pci-first', 'pci-second'], ['usb-first', 'usb-second'],
            target=None, devtmpfs=None, netns=None, system_bus=None, udev=None)
        for option in ('--pci-ids', '--usb-ids'):
            with self.subTest(option=option), patch.object(iotree, 'collect') as collect:
                with self.assertRaises(SystemExit) as raised:
                    self.invoke([option, 'database.ids', 'extra-positional'])
                self.assertEqual(raised.exception.code, 2)
                collect.assert_not_called()

    def test_id_candidates_use_first_readable_without_merging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing, first, second = (root / name for name in ('missing', 'first', 'second'))
            first.write_text('1234  First vendor\n\t5678  First device\n')
            second.write_text('1234  Second vendor\n\t9999  Second device\n')
            expected = ({'1234': 'First vendor'}, {'1234:5678': 'First device'})
            self.assertEqual(iotree.load_ids([missing, first, second], []), expected)
            self.assertEqual(iotree.load_ids(None, [missing, first, second]), expected)
            self.assertEqual(iotree.load_ids(first, [second]), expected)
            first.write_text('')
            self.assertEqual(iotree.load_ids([first, second], []), ({}, {}))
            with self.assertRaisesRegex(ValueError, 'No readable ID database'):
                iotree.load_ids([missing], [second])
            self.assertEqual(iotree.load_ids(None, [missing]), ({}, {}))

    def test_id_candidates_skip_permission_denied(self):
        from unittest.mock import mock_open
        readable = mock_open(read_data='1234  Accessible vendor\n')
        def open_candidate(path, **kwargs):
            if path == 'denied':
                raise PermissionError('denied')
            return readable(path, **kwargs)
        with patch('builtins.open', side_effect=open_candidate):
            self.assertEqual(iotree.load_ids(['denied', 'readable'], []),
                             ({'1234': 'Accessible vendor'}, {}))

    def test_main_collects_synthetic_sysfs_and_preserves_raw_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / 'devices/pci0000:00/0000:00:01.0'
            device.mkdir(parents=True)
            index = root / 'bus/pci/devices'
            index.mkdir(parents=True)
            (index / device.name).symlink_to('../../../devices/pci0000:00/' + device.name)
            (device / 'vendor').write_text('0x1234\n')
            (device / 'device').write_text('0x5678\n')
            link_speed = b' 8.0 GT/s \xff\n'
            (device / 'current_link_speed').write_bytes(link_speed)
            raw = bytes(range(64))
            (device / 'config').write_bytes(raw)
            ids = root / 'empty.ids'
            ids.write_text('')
            code, stdout, stderr = self.invoke([
                '--sysfs', str(root), '--pci-ids', str(ids), '--usb-ids', str(ids),
                '--capture', '--target', 'synthetic'])
        self.assertEqual(code, 0, stderr)
        data = iotree.decode_capture(stdout)
        self.assertEqual(data['target'], 'synthetic')
        self.assertEqual(len(data['facts']['records']), 1)
        record = data['facts']['records'][0]
        self.assertEqual(record['path'], 'devices/pci0000:00/0000:00:01.0')
        self.assertEqual(record['attributes']['vendor']['value'], '0x1234\n')
        speed = record['attributes']['current_link_speed']
        self.assertEqual(speed['encoding'], 'base64')
        self.assertEqual(speed['bytes_read'], len(link_speed))
        self.assertEqual(base64.b64decode(speed['value']), link_speed)
        config = record['attributes']['config']
        self.assertEqual(config['bytes_read'], 64)
        self.assertEqual(base64.b64decode(config['value']), raw)

    def test_capture_exports_raw_reads_without_interpretation(self):
        data = capture([pci()])
        with patch.object(iotree, 'collect', return_value=data) as collect, patch.object(
                iotree, 'build_topology', side_effect=AssertionError('interpreted capture')), patch.object(
                iotree, 'render_html', side_effect=AssertionError('rendered capture')):
            code, stdout, stderr = self.invoke(['--capture', '--target', 'rootless-host'])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout), data)
        self.assertIn(iotree.ROOTLESS_WARNING, stderr)
        collect.assert_called_once_with(None, None, None, target='rootless-host', devtmpfs=None,
                                       netns=None, system_bus=None, udev=None)

    def test_executable_logs_to_stderr_and_keeps_stdout_valid_json(self):
        data = capture([pci()])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(data))
            result = subprocess.run(
                [sys.executable, '-B', str(Path(iotree.__file__).resolve()),
                 '--replay', str(path), '--capture'],
                text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), data)
        self.assertIn('WARNING: ' + iotree.ROOTLESS_WARNING, result.stderr)

    def test_replay_capture_preserves_raw_bytes_and_privilege_context(self):
        device = pci()
        device['attributes']['config'] = iotree.fact(
            'AAECAw==', sources=['config'], bytes_read=4, reported_size=4096)
        data = capture([device], root=True)
        data['collection_account'] = 'observed-account'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(data))
            with patch.object(iotree, 'collect', side_effect=AssertionError('recollected')), patch.object(
                    iotree, 'build_topology', side_effect=AssertionError('interpreted')), patch.object(
                    iotree, 'load_ids', side_effect=AssertionError('read IDs')), patch.object(
                    iotree.pwd, 'getpwuid', side_effect=AssertionError('read current account')):
                code, stdout, stderr = self.invoke(['--replay', str(path), '--capture'])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout), data)
        self.assertNotIn(iotree.ROOTLESS_WARNING, stderr)

    def test_replay_html_uses_saved_target_and_rootless_context(self):
        data = capture([pci()])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(data))
            with patch.object(iotree, 'collect', side_effect=AssertionError('recollected')), patch.object(
                    iotree.os, 'geteuid', side_effect=AssertionError('read replay UID')):
                code, document, stderr = self.invoke(['--replay', str(path)])
            self.assertEqual(code, 0)
        self.assertIn('<svg id="diagram"', document)
        self.assertTrue(document.startswith('<!doctype html>'))
        self.assertIn('<title>I/O tree: synthetic</title>', document)
        root = iotree.build_topology(data)['nodes'][0]
        self.assertEqual(root['name'], data['target'])
        self.assertIn(iotree.ROOTLESS_WARNING, document)
        self.assertIn(iotree.ROOTLESS_WARNING, stderr)

    def test_replay_rejects_conflicting_target_without_recollection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(capture()))
            with patch.object(iotree, 'collect', side_effect=AssertionError('recollected')):
                code, stdout, stderr = self.invoke(
                    ['--replay', str(path), '--target', 'another-host'])
        self.assertEqual(code, 1)
        self.assertEqual(stdout, '')
        self.assertIn('conflicts', stderr)

    def test_invalid_replay_logs_error_without_document_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            for document in ('{', '{"target":"a","target":"a"}', '{}'):
                with self.subTest(document=document):
                    path.write_text(document)
                    with patch.object(iotree, 'collect', side_effect=AssertionError('recollected')):
                        code, stdout, stderr = self.invoke(['--replay', str(path)])
                    self.assertEqual(code, 1)
                    self.assertEqual(stdout, '')
                    self.assertIn('ERROR:', stderr)

    def test_argument_errors_and_help_do_not_collect(self):
        cases = [(['--help'], 0), (['-o', 'tree.html'], 2), (['--output', 'tree.html'], 2),
                 (['--capture', 'unsupported'], 2)]
        for option in ('--sysfs', '--devtmpfs', '--netns', '--system-bus', '--pci-ids', '--usb-ids'):
            cases.append((['--replay', 'unused.json', option, '/sys'], 2))
        with patch.object(iotree, 'collect', side_effect=AssertionError('collected')):
            for args, expected in cases:
                with self.subTest(args=args), patch('sys.stdout', StringIO()), patch('sys.stderr', StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        iotree.main(args)
                    self.assertEqual(raised.exception.code, expected)

    def test_invalid_envelopes_records_and_raw_facts_are_rejected(self):
        good = capture([pci()])
        mutations = [lambda d: d.update(effective_uid=0),
                     lambda d: d.update(target='../host'),
                     lambda d: d['facts']['records'][0].update(path='../devices'),
                     lambda d: d['facts']['records'][0].update(kind=[]),
                     lambda d: d['facts']['records'][0]['attributes'].update(vendor={}),
                     lambda d: d['facts']['records'][0]['attributes'].update(vendor=iotree.fact(1234)),
                     lambda d: d['facts'].update(errors=[{'status': 'permission_denied'}])]
        self.assertEqual(iotree.decode_capture(json.dumps(good)), good)
        for mutate in mutations:
            bad = copy.deepcopy(good)
            mutate(bad)
            with self.subTest(capture=bad), self.assertRaises(ValueError):
                iotree.validate_capture(bad)

    def test_permission_diagnostics_stay_out_of_json(self):
        data = capture([pci()])
        data['facts']['records'][0]['attributes']['config'] = iotree.unavailable(
            'permission_denied', ['bus/pci/devices/config'])
        with patch.object(iotree, 'collect', return_value=data):
            code, stdout, stderr = self.invoke(['--capture'])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout), data)
        self.assertIn('unavailable due to permission', stderr)
        self.assertIn('see capture details', stderr)
