"""Selected device mounts, read-only node access and LVM scan context."""
import base64
import errno
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import iotree as io


class DeviceMountTests(unittest.TestCase):
    def test_discovery_uses_complete_mount_and_decodes_paths(self):
        mounts = (
            '1 0 0:1 / /dev rw - tmpfs tmpfs rw\n'
            '2 0 0:2 /dri /partial rw - devtmpfs devtmpfs rw\n'
            '3 0 0:2 / /nodes\\040here\\134mount rw shared:1 - devtmpfs devtmpfs rw\n'
            '4 0 0:2 / /later rw - devtmpfs devtmpfs rw\n')
        with patch.object(Path, 'read_text', return_value=mounts):
            self.assertEqual(io.discover_devtmpfs_mount(), '/nodes here\\mount')
        with patch.object(Path, 'read_text', return_value=''):
            with self.assertRaisesRegex(ValueError, 'No complete devtmpfs mount.*--devtmpfs DIR'):
                io.discover_devtmpfs_mount()
        with patch.object(Path, 'read_text', side_effect=PermissionError('denied')):
            with self.assertRaises(PermissionError):
                io.discover_devtmpfs_mount()

    def test_queries_open_selected_nodes_and_verify_device_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            queries = io.DeviceQueries([], root)
            observed = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=os.makedev(81, 0))
            with patch.object(io.os, 'open', return_value=12) as opened, \
                    patch.object(io.os, 'fstat', return_value=observed), \
                    patch.object(io.os, 'close') as close:
                self.assertEqual(queries.open_device('video0', io.fact('81:0')), 12)
                self.assertEqual(opened.call_args[0][0], root / 'video0')
                close.assert_not_called()
                with self.assertRaisesRegex(OSError, 'Device number differs'):
                    queries.open_device('video0', io.fact('81:1'))
                close.assert_called_once_with(12)
            (root / 'escape').symlink_to(root.parent / 'outside')
            with patch.object(io.os, 'open', side_effect=AssertionError('outside device opened')):
                for name in ('escape', '../outside', '/outside'):
                    with self.subTest(name=name), self.assertRaises(OSError) as caught:
                        queries.open_device(name, io.fact('81:0'))
                    self.assertEqual(caught.exception.errno, errno.EPERM)

    def test_explicit_roots_bypass_discovery_and_reach_queries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sysfs, devices = root / 'kernel', root / 'nodes'
            (sysfs / 'devices').mkdir(parents=True)
            devices.mkdir()
            video = sysfs / 'class/video4linux/video0'
            video.mkdir(parents=True)
            (video / 'dev').write_text('81:0')
            with patch.object(io, 'discover_mount', side_effect=AssertionError('mount discovery')), \
                    patch.object(io, 'route_links', return_value=[]), \
                    patch.object(io, 'lvm_report', return_value=io.unavailable()) as lvm, \
                    patch.object(io.DeviceQueries, 'video', autospec=True, return_value={}) as query:
                data = io.collect(str(sysfs), devtmpfs=str(devices))
            lvm.assert_called_once_with(devices)
            self.assertEqual(query.call_args[0][0].root, devices)
            self.assertEqual(query.call_args[0][1], 'video0')
            io.validate_capture(data)
            with self.assertRaises(OSError):
                io.collect(str(sysfs), devtmpfs=str(root / 'missing'))

    def test_lvm_scans_selected_root_and_only_stats_local_block_nodes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'device "tree\\name'
            root.mkdir()
            (root / 'alias').symlink_to('disk0')
            (root / 'escape').symlink_to(root.parent / 'outside')
            rows = [dict(pv_name=str(root / name), pv_uuid='', vg_name='', vg_uuid='', pv_size='0') for name in ('disk0', 'alias', 'ordinary', 'escape')]
            rows.append(dict(rows[0], pv_name=str(root.parent / 'outside')))
            result = SimpleNamespace(returncode=0, stderr=b'', stdout=json.dumps({'report': [{'pv': rows}]}).encode())
            original_stat = Path.stat
            inspected = []

            def node_stat(path, *args, **kwargs):
                if path == root / 'disk0':
                    inspected.append(path)
                    return SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=os.makedev(8, 0))
                if path == root / 'ordinary':
                    return SimpleNamespace(st_mode=stat.S_IFREG, st_rdev=0)
                if path == root.parent / 'outside':
                    raise AssertionError('outside node inspected')
                return original_stat(path, *args, **kwargs)

            with patch.object(io.shutil, 'which', return_value='/usr/bin/pvs'), \
                    patch.object(io.subprocess, 'run', return_value=result) as run, \
                    patch.object(Path, 'stat', node_stat):
                report = io.lvm_report(root)
            self.assertEqual(report['status'], 'known')
            self.assertEqual(base64.b64decode(report['value']), result.stdout)
            observed = [io.value(report['devices'][row['pv_name']]) for row in rows]
            block = {'st_mode': stat.S_IFBLK, 'st_rdev': os.makedev(8, 0)}
            self.assertEqual(observed, [block, block, {'st_mode': stat.S_IFREG, 'st_rdev': 0}, None, None])
            self.assertEqual(inspected, [root / 'disk0', root / 'disk0'])
            args, kwargs = run.call_args
            config = args[0][args[0].index('--config') + 1]
            quoted = '"' + str(root).replace('\\', '\\\\').replace('"', '\\"') + '"'
            self.assertIn('dir = ' + quoted, config)
            self.assertIn('scan = [ ' + quoted + ' ]', config)
            self.assertIn('obtain_device_list_from_udev = 0', config)
            self.assertEqual(kwargs['env']['DM_DEV_DIR'], str(root))
            self.assertIn('--readonly', args[0])
