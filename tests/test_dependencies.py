"""Synthetic storage and network provider graphs and their offline interactions."""
import base64
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import MagicMock, patch

import iotree as io
from tests.test_core import capture, pci, record


def observed(kind, name, path, **attrs):
    if kind == 'block':
        attrs.setdefault('queue/logical_block_size', '512')
    result = record(kind, name, path)
    result['attributes'].update({k: io.fact(v, sources=[path + '/' + k]) for k, v in attrs.items()})
    return result


def link(record, key, target):
    record['links'][key] = io.fact(target['path'], sources=[record['path'] + '/' + key])


def lvm_fact(rows, sources=('lvm/pvs',)):
    devices, report = {}, []
    for row in rows:
        row = {'pv_name': '/dev/unavailable', 'pv_size': '0', **row}
        number = row.pop('dev', '')
        devices[row['pv_name']] = io.unavailable()
        if number:
            major, minor = map(int, number.split(':'))
            devices[row['pv_name']] = io.fact({'st_mode': stat.S_IFBLK, 'st_rdev': os.makedev(major, minor)})
        report.append(row)
    document = json.dumps({'report': [{'pv': report}]}).encode()
    return io.fact(base64.b64encode(document).decode(), sources=sources, encoding='base64', devices=devices)


def network_capture():
    controller = pci()
    ports = [observed('net', name, controller['path'] + '/net/' + name, type='1') for name in ('port0', 'port1')]
    bond, bridge, vlan, tap = [observed('net', name, 'devices/virtual/net/' + name, net_kind=kind)
                              for name, kind in [('bond0', 'bond'), ('br0', 'bridge'),
                                                 ('br0.66', 'vlan'), ('tap0', 'tun')]]
    for port in ports:
        link(port, 'master', bond)
    link(bond, 'master', bridge)
    link(tap, 'master', bridge)
    link(vlan, 'lower_br0', bridge)
    vlan['attributes']['vlan_id'] = io.fact('66')
    return capture([controller] + ports + [bond, bridge, vlan, tap])


def named_pairs(view):
    names = {n['id']: n['name'] for n in view['nodes']}
    return {(names[e['parent']], names[e['child']]) for e in view['edges'] if e['kind'] == 'dependency'}


class DependencyTests(unittest.TestCase):
    def test_even_sibling_stacks_straddle_their_provider(self):
        for count in (2, 4):
            with self.subTest(count=count):
                provider = dict(id='provider', kind='network_interface', name='provider')
                siblings = [dict(id='virtual:' + str(i), kind='software_network', software=True,
                                 name='vlan.' + str(i), observations={}) for i in reversed(range(count))]
                nodes = [provider] + siblings
                edges = [dict(parent='provider', child=n['id'], kind='dependency') for n in siblings]
                heights = {n['id']: 100 for n in nodes}
                positions = {'provider': dict(x=64, y=1000, width=300, height=100)}
                io.dependency_positions(nodes, edges, positions, heights, 64, 300, 96, 40)
                vertical = sorted(siblings, key=lambda n: positions[n['id']]['y'])
                self.assertEqual([n['name'] for n in vertical], ['vlan.' + str(i) for i in range(count)])
                top = positions[vertical[0]['id']]['y']
                bottom = positions[vertical[-1]['id']]['y'] + 100
                self.assertEqual((top + bottom) / 2, 1050)
                self.assertTrue(all(positions[n['id']]['y'] + 50 != 1050 for n in siblings))

    @unittest.skipUnless(shutil.which('node'), 'optional offline UI check requires Node.js')
    def test_virtual_siblings_have_natural_visual_order_with_unequal_heights(self):
        data = network_capture()
        bridge = next(r for r in data['facts']['records'] if r['name'] == 'br0')
        for number in (100, 2, 10):
            vlan = observed('net', 'br0.' + str(number), 'devices/virtual/net/br0.' + str(number),
                            net_kind='vlan', vlan_id=str(number))
            link(vlan, 'lower_br0', bridge)
            data['facts']['records'].insert(0, vlan)
        view = io.build_topology(data)
        next(n for n in view['nodes'] if n['name'] == 'br0.10')['label'] += ' · ' + 'observed data ' * 20
        positions = io.diagram_layout(view)
        siblings = [n for n in view['nodes'] if n['name'].startswith('br0.')]
        self.assertEqual([n['name'] for n in sorted(siblings, key=lambda n: positions[n['id']]['y'])],
                         ['br0.2', 'br0.10', 'br0.66', 'br0.100'])
        for i, left in enumerate(siblings):
            a = positions[left['id']]
            for right in siblings[i + 1:]:
                b = positions[right['id']]
                self.assertTrue(a['y'] + a['height'] <= b['y'] or b['y'] + b['height'] <= a['y'])
        document = io.render_html(view)
        payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
        checks = r"""
const siblings=data.nodes.filter(n=>n.name.startsWith('br0.'));
function check(){const shown=siblings.filter(n=>nodeElements.get(n.id).style.display!=='none');
const vertical=shown.sort((a,b)=>Number(nodeElements.get(a.id).attributes.transform.match(/[-+]?[0-9]*\.?[0-9]+/g)[1])-Number(nodeElements.get(b.id).attributes.transform.match(/[-+]?[0-9]*\.?[0-9]+/g)[1]));
assert.deepEqual(vertical.map(n=>n.name),[...vertical].sort((a,b)=>naturalCompare(a.name,b.name)).map(n=>n.name));}
check();for(const n of data.nodes){const p=expected[n.id];assert.equal(nodeElements.get(n.id).attributes.transform,'translate('+p.x+' '+p.y+')');}
const bridge=data.nodes.find(n=>n.name==='br0');collapsed.add(bridge.id);relayout();check();
document.getElementById('search').value='br0.';relayout();check();
document.getElementById('search').value='';collapsed.clear();relayout();check();
"""
        result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                input=json.dumps(dict(data=payload, script=io.JS, graphChecks=checks, expected=positions)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_lvm_groups_share_branch_trunks_and_keep_distinct_colors(self):
        disks, volumes, pvs = [], [], []
        for index, (vg, name) in enumerate([('a', 'pool--fast'), ('b', 'other')]):
            disk_name = f'disk{index}'
            dev = f'8:{index * 16}'
            disk = observed('block', disk_name, 'devices/controller/block/' + disk_name,
                            size='1024', dev=dev)
            disks.append(disk)
            pvs.append(dict(pv_name='/dev/' + disk_name, pv_uuid='pv-' + vg,
                            vg_uuid=vg * 32, vg_name=name.replace('--', '-'), dev=dev))
            for index in (10, 2, 1):
                lv = observed('block', 'dm-' + str(len(volumes)),
                              'devices/virtual/block/dm-' + str(len(volumes)), size='128',
                              **{'dm/name': name + '-volume' + str(index),
                                 'dm/uuid': 'LVM-' + vg * 32 + format(index, '032x')})
                link(lv, 'slave:' + disk_name, disk)
                volumes.append(lv)
        data = capture(disks + volumes)
        data['facts']['lvm'] = lvm_fact(pvs)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            result = subprocess.run([sys.executable, '-B', str(Path(io.__file__).resolve()),
                                     '--replay', str(path)], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = result.stdout
        view = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                                    document, re.S)[1])
        groups = [n for n in view['nodes'] if n['kind'] == 'volume_group']
        self.assertEqual({n['name'] for n in groups}, {'pool-fast', 'other'})
        positions = {ident: (float(x), float(y)) for ident, x, y in
                     re.findall(r'data-node-id="([^"]+)"[^>]*transform="translate\((\S+) (\S+?)\)"', document)}
        paths = dict(re.findall(r'data-edge-id="(\d+)"[^>]*>\s*<path class="link-stroke" d="([^"]+)"', document))
        colors = dict(re.findall(r'data-node-id="([^"]+)"[^>]*><title>.*?</title>\s*<(?:rect|polygon)[^>]*stroke="([^"]+)"',
                                 document))
        self.assertNotEqual(colors[groups[0]['id']], colors[groups[1]['id']])
        trunks = set()
        for group in groups:
            branches = {str(i): e['child'] for i, e in enumerate(view['edges']) if e['parent'] == group['id']}
            self.assertEqual(len(branches), 3)
            names = {n['id']: n['name'] for n in view['nodes']}
            visual = sorted(branches.values(), key=lambda ident: positions[ident][1])
            self.assertEqual(visual, sorted(visual, key=lambda ident: io.natural(names[ident])))
            self.assertEqual(len({positions[child][0] for child in branches.values()}), 1)
            bends = {float(re.search(r'H([\d.]+)', paths[index])[1]) for index in branches}
            self.assertEqual(len(bends), 1)
            trunks.update(bends)
            self.assertTrue(all(colors[child] == colors[group['id']] for child in branches.values()))
        self.assertEqual(len(trunks), len(groups))
        if shutil.which('node'):
            script = re.search(r'<script>(.*?)</script></body>', document, re.S)[1]
            expected = {str(index): paths[str(index)]
                        for index, e in enumerate(view['edges']) if e['kind'] == 'dependency'}
            checks = r"""
const normalize=path=>path.replace(/-?\d+(?:\.\d+)?/g,x=>String(Number(x)));
function checkRoutes(){for(const [index,path] of Object.entries(expected))assert.equal(normalize(edgeElements[Number(index)].querySelector('.link-stroke').attributes.d),normalize(path));}
checkRoutes();const group=data.nodes.find(n=>n.kind==='volume_group');collapsed.add(group.id);relayout();
for(const [index,e] of data.edges.entries()){
 if(e.parent!==group.id)continue;
 assert.equal(edgeElements[index].style.display,'none');
 assert.equal(nodeElements.get(e.child).style.display,'none');
}
collapsed.clear();relayout();checkRoutes();
"""
            result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                    input=json.dumps(dict(data=view, script=script, graphChecks=checks, expected=expected)),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_network_components_require_hardware_but_retain_virtual_peers(self):
        data = network_capture()
        bridge = observed('net', 'isolated', 'devices/virtual/net/isolated', net_kind='bridge')
        tap = observed('net', 'isolated-tap', 'devices/virtual/net/isolated-tap', net_kind='tun')
        vlan = observed('net', 'isolated.2', 'devices/virtual/net/isolated.2', net_kind='vlan')
        link(tap, 'master', bridge)
        link(vlan, 'lower_isolated', bridge)
        data['facts']['records'].extend([bridge, tap, vlan])
        view = io.build_topology(data)
        self.assertFalse(any(n['name'].startswith('isolated') for n in view['nodes']))
        self.assertIn(('tap0', 'br0'), named_pairs(view))
        self.assertIn(('bond0', 'br0'), named_pairs(view))
        self.assertIn(('br0', 'br0.66'), named_pairs(view))
        self.assertEqual(len(data['facts']['records']), 10)

    def test_lvm_slave_link_alone_does_not_draw_lvm_stack(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='1024')
        lv = observed('block', 'dm-0', 'devices/virtual/block/dm-0', size='512',
                      **{'dm/name': 'pool-root', 'dm/uuid': 'LVM-' + 'a' * 32 + 'b' * 32})
        link(lv, 'slave:disk0', disk)
        for status in ('not_exposed', 'permission_denied', 'read_error'):
            with self.subTest(status=status):
                data = capture([disk, lv])
                data['facts']['lvm'] = io.unavailable(status, ['lvm/pvs'])
                view = io.build_topology(data)
                self.assertFalse(any(n.get('software') for n in view['nodes']))
                self.assertEqual(named_pairs(view), set())

    def test_device_mapper_with_empty_uuid_on_replay(self):
        origin = observed('block', 'disk0', 'devices/controller/block/disk0', size='1024')
        cow = observed('block', 'disk1', 'devices/controller/block/disk1', size='1024')
        snapshot = observed('block', 'dm-0', 'devices/virtual/block/dm-0', size='1024',
                            **{'dm/name': 'snapshot', 'dm/uuid': '',
                               'dm/table': '0 1024 snapshot 8:0 8:16 P 8'})
        for device in (origin, cow):
            link(snapshot, 'slave:' + device['name'], device)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            path.write_text(json.dumps(capture([origin, cow, snapshot])), encoding='utf-8')
            result = subprocess.run([sys.executable, '-B', str(Path(io.__file__).resolve()),
                                     '--replay', str(path)], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('<title>Device mapper: snapshot</title>', result.stdout)
        self.assertIn('</title>• 0 1024 snapshot 8:0 8:16 P 8</text>', result.stdout)
        view = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                                    result.stdout, re.S)[1])
        self.assertEqual(named_pairs(view), {('disk0', 'snapshot'), ('disk1', 'snapshot')})

    def test_lvm_titles_use_full_dm_names(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='1024', dev='8:0')
        for report_name in (False, True):
            for dm_name, expected_vg, expected_lv in (
                    ('vgFast-lvSwap', 'vgFast', 'vgFast-lvSwap'),
                    ('pool--fast-swap--data', 'pool-fast', 'pool--fast-swap--data'),
                    (None, 'Unknown VG', 'dm-0'),
                    ('custom', 'Unknown VG', 'custom'),
                    ('pool-root-real', 'Unknown VG', 'pool-root-real')):
                with self.subTest(report_name=report_name, dm_name=dm_name):
                    lv = observed('block', 'dm-0', 'devices/virtual/block/dm-0', size='512',
                                  **{'dm/name': dm_name, 'dm/uuid': 'LVM-' + 'a' * 32 + 'b' * 32})
                    if dm_name is None:
                        del lv['attributes']['dm/name']
                    link(lv, 'slave:disk0', disk)
                    data = capture([disk, lv])
                    data['facts']['lvm'] = lvm_fact([
                        dict(pv_name='/dev/disk0', dev='8:0', pv_uuid='pv-id',
                             vg_uuid='a' * 32, vg_name=expected_vg)])
                    if not report_name:
                        data['facts']['lvm'] = io.unavailable()
                        consumer = observed('block', 'dm-1', 'devices/virtual/block/dm-1',
                                            size='512', **{'dm/name': 'consumer', 'dm/uuid': ''})
                        link(consumer, 'slave:dm-0', lv)
                        link(consumer, 'slave:disk0', disk)
                        data['facts']['records'].append(consumer)
                    view = io.build_topology(data)
                    node = next(n for n in view['nodes'] if n['kind'] == 'logical_volume')
                    group = next(n for n in view['nodes'] if n['kind'] == 'volume_group')
                    self.assertEqual(group['name'], expected_vg)
                    self.assertEqual(node['name'], expected_lv)
                    self.assertEqual(node['label'], expected_lv)
                    self.assertEqual(io.node_title(node), expected_lv)
                    self.assertEqual(io.value(io.attribute(node['observations'], 'dm/name')), dm_name)
                    self.assertFalse(any(r['kind'] == 'summary' for r in io.device_content(node)['rows']))
                    if dm_name:
                        self.assertIn(dm_name, io.render_html(view))

    def test_lvm_name_with_different_vg_prefix_retains_full_spelling(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='1024', dev='8:0')
        lv = observed('block', 'dm-0', 'devices/virtual/block/dm-0',
                      **{'dm/name': 'other-root', 'dm/uuid': 'LVM-' + 'a' * 32 + 'b' * 32})
        data = capture([disk, lv])
        data['facts']['lvm'] = lvm_fact([
            dict(pv_name='/dev/disk0', dev='8:0', pv_uuid='pv-id',
                 vg_uuid='a' * 32, vg_name='pool')])
        view = io.build_topology(data)
        node = next(n for n in view['nodes'] if n['kind'] == 'logical_volume')
        self.assertEqual(node['name'], 'other-root')
        self.assertIn(('pool', 'other-root'), named_pairs(view))

    def test_lvm_layers_preserve_raid_and_thin_dependencies_on_replay(self):
        controller = pci()
        disk = observed('block', 'disk0', controller['path'] + '/block/disk0', size='1024', dev='8:0')
        mappings = {}
        for index, (name, uuid) in enumerate((
                ('array_rimage_0', '1' * 32), ('array_rmeta_0', '2' * 32),
                ('array_rimage_1-missing_0_0', '3' * 32 + '-missing_0_0'),
                ('array_rimage_1', '3' * 32), ('array', '4' * 32),
                ('thin--pool_tdata', '5' * 32 + '-tdata'),
                ('thin--pool_tmeta', '6' * 32 + '-tmeta'),
                ('thin--pool-tpool', '7' * 32 + '-tpool'),
                ('thin--pool', '7' * 32 + '-pool'), ('thin', '8' * 32),
                ('thin_snapshot', '9' * 32))):
            dm = f'dm-{index}'
            mappings[name] = observed('block', dm, 'devices/virtual/block/' + dm,
                                      **{'dm/name': 'vg--test-' + name, 'dm/uuid': 'LVM-' + 'a' * 32 + uuid})
        link(mappings['array_rimage_0'], 'slave:disk0', disk)
        for consumer, providers in {
            'array_rimage_1': ('array_rimage_1-missing_0_0',),
            'array': ('array_rimage_0', 'array_rmeta_0', 'array_rimage_1'),
            'thin--pool-tpool': ('thin--pool_tdata', 'thin--pool_tmeta'),
            'thin--pool': ('thin--pool-tpool',),
            'thin': ('thin--pool-tpool',),
            'thin_snapshot': ('thin--pool-tpool',),
        }.items():
            for name in providers:
                provider = mappings[name]
                link(mappings[consumer], 'slave:' + provider['name'], provider)

        for exposed in (True, False):
            with self.subTest(exposed=exposed), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'capture.json'
                records = [controller, disk] + [record for name, record in mappings.items()
                                                if exposed or name != 'thin--pool']
                data = capture(records)
                data['facts']['lvm'] = lvm_fact([
                    dict(pv_name='/dev/disk0', dev='8:0', pv_uuid='pv-id',
                         vg_uuid='a' * 32, vg_name='vg-test')])
                path.write_text(json.dumps(data), encoding='utf-8')
                result = subprocess.run([sys.executable, '-B', str(Path(io.__file__).resolve()),
                                         '--replay', str(path)], capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                view = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                                            result.stdout, re.S)[1])
                kinds = {io.remove_prefix(n['name'], 'vg--test-'): n['kind'] for n in view['nodes']}
                pool_mapping = 'thin--pool-tpool'
                pool = 'thin--pool' if exposed else pool_mapping
                self.assertEqual({name for name, kind in kinds.items() if kind == 'logical_volume'},
                                 {'array', pool, 'thin', 'thin_snapshot'})
                self.assertIn(f'<title>LVM Thin Pool: vg--test-{pool}</title>', result.stdout)
                self.assertEqual(result.stdout.count('>LVM Thin Pool</text>'), 1)
                self.assertEqual(kinds['array_rimage_0'], 'mapped_block')
                self.assertEqual(kinds['array_rimage_1-missing_0_0'], 'mapped_block')
                self.assertIn('text-decoration="line-through">vg--test-array_rimage_1-missing_0_0</text>', result.stdout)
                expected = {('disk0', 'disk0'), ('disk0', 'vg-test'),
                            ('vg-test', 'array_rimage_0'), ('vg-test', 'array_rmeta_0'),
                            ('vg-test', 'array_rimage_1-missing_0_0'),
                            ('array_rimage_1-missing_0_0', 'array_rimage_1'),
                            ('array_rimage_0', 'array'), ('array_rimage_1', 'array'), ('array_rmeta_0', 'array'),
                            ('vg-test', 'thin--pool_tdata'), ('vg-test', 'thin--pool_tmeta'),
                            ('thin--pool_tdata', pool_mapping), ('thin--pool_tmeta', pool_mapping),
                            (pool, 'thin'), (pool, 'thin_snapshot')}
                if exposed:
                    expected.add((pool_mapping, pool))
                self.assertEqual({(io.remove_prefix(parent, 'vg--test-'), io.remove_prefix(child, 'vg--test-'))
                                  for parent, child in named_pairs(view)}, expected)
                domain = next(f for f in view['frames'] if f['kind'] == 'domain')
                for node in view['nodes']:
                    if node['name'] in ('vg--test-array_rimage_1-missing_0_0', 'vg--test-array_rimage_1', 'vg--test-array'):
                        self.assertIn(node['id'], domain['members'])

    def test_bond_bridge_vlan_join_split_and_orphan(self):
        data = network_capture()
        bridge = next(r for r in data['facts']['records'] if r['name'] == 'br0')
        vlan = observed('net', 'br0.67', 'devices/virtual/net/br0.67', net_kind='vlan', vlan_id='67')
        link(vlan, 'lower_br0', bridge)
        data['facts']['records'].append(vlan)
        view = io.build_topology(data)
        self.assertEqual(named_pairs(view), {('port0', 'bond0'), ('port1', 'bond0'), ('bond0', 'br0'),
                                            ('tap0', 'br0'), ('br0', 'br0.66'), ('br0', 'br0.67')})
        software = [n for n in view['nodes'] if n.get('software')]
        self.assertEqual(len(software), 5)
        self.assertTrue(all(n['parent'] is None and io.value(n['iommu_group']) is None for n in software))
        self.assertTrue(all(e['current_rate']['status'] == 'not_applicable'
                            for e in view['edges'] if e['kind'] == 'dependency'))

    def test_partition_raid_pv_vg_multiple_lvs(self):
        disk0 = observed('block', 'disk0', 'devices/controller/block/disk0', size='1024', dev='8:0')
        disk1 = observed('block', 'disk1', 'devices/controller/block/disk1', size='1024', dev='8:16')
        part = observed('block', 'disk0p2', disk0['path'] + '/disk0p2', partition='2', size='512', dev='8:2')
        raid = observed('block', 'md0', 'devices/virtual/block/md0', dev='9:0', size='512',
                        **{'md/level': 'raid1', 'md/degraded': '0'})
        link(raid, 'slave:disk0p2', part)
        link(raid, 'slave:disk1', disk1)
        vg_uuid = 'a' * 32
        lvs = [observed('block', 'dm-' + str(i), 'devices/virtual/block/dm-' + str(i), size='128',
                        **{'dm/name': 'pool-volume' + str(i), 'dm/uuid': 'LVM-' + vg_uuid + str(i) * 32})
               for i in (0, 1)]
        for lv in lvs:
            link(lv, 'slave:md0', raid)
        data = capture([disk0, disk1, part, raid] + lvs)
        data['facts']['lvm'] = lvm_fact([dict(pv_name='/dev/md0', pv_uuid='pv-id', vg_name='pool',
                                                      vg_uuid=vg_uuid, pv_size='262144', pv_free='131072',
                                                      vg_size='1048576.00', vg_free='65536.00', dev='9:0')], sources=['lvm/pvs'])
        io.validate_capture(data)
        view = io.build_topology(data)
        self.assertEqual(named_pairs(view), {('disk0p2', 'md0'), ('disk1', 'md0'),
                                            ('md0', 'md0'), ('md0', 'pool'),
                                            ('pool', 'pool-volume0'), ('pool', 'pool-volume1')})
        bykind = {n['kind']: n for n in view['nodes']}
        self.assertEqual(bykind['physical_volume']['lvm_pv']['pv_uuid'], 'pv-id')
        self.assertEqual(bykind['physical_volume']['label'], 'md0')
        self.assertEqual(io.lvm_capacity_rows(bykind['physical_volume']),
                         ['Size: 256.00 KiB = 512 * 512', 'Free: 128.00 KiB = 256 * 512'])
        self.assertEqual(io.lvm_capacity_rows(bykind['volume_group']),
                         ['Size: 1.00 MiB = 2048 * 512', 'Free: 64.00 KiB = 128 * 512'])
        self.assertIn('Degraded: 0', io.identification_rows(bykind['raid_array']))
        positions = io.diagram_layout(view)
        for e in view['edges']:
            if e['kind'] == 'dependency':
                self.assertGreater(positions[e['child']]['x'], positions[e['parent']]['x'])
        self.assertEqual(len({n['id'] for n in view['nodes']}), len(view['nodes']))

    def test_ram_disk_and_its_pv_align_with_other_vg_members(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='1024', dev='8:0')
        part = observed('block', 'disk0p1', disk['path'] + '/disk0p1',
                        partition='1', size='512', dev='8:1')
        ram = observed('block', 'ram0', 'devices/virtual/block/ram0', size='512', dev='1:0')
        lv = observed('block', 'dm-0', 'devices/virtual/block/dm-0', size='256',
                      **{'dm/name': 'pool-root', 'dm/uuid': 'LVM-' + 'a' * 32 + 'b' * 32})
        link(lv, 'slave:ram0', ram)
        data = capture([disk, part, ram, lv])
        isolated = io.build_topology(io.validate_capture(data))
        self.assertFalse(any(n.get('software') for n in isolated['nodes']))
        data['facts']['lvm'] = lvm_fact([
            dict(pv_name='/dev/' + name, pv_uuid=name, vg_name='pool', vg_uuid='a' * 32, dev=dev)
            for name, dev in [('disk0p1', '8:1'), ('ram0', '1:0')]])
        view = io.build_topology(io.validate_capture(data))
        positions = io.diagram_layout(view)
        def x(kind, name):
            node = next(n for n in view['nodes'] if n['kind'] == kind and n['name'] == name)
            return positions[node['id']]['x']
        self.assertGreater(x('block_device', 'disk0'), io.DIAGRAM_MARGIN)
        self.assertEqual(x('ram_disk', 'ram0'), x('block_device', 'disk0'))
        self.assertEqual(x('physical_volume', 'ram0'), x('physical_volume', 'disk0p1'))
        self.assertIn(('pool', 'pool-root'), named_pairs(view))
        self.assertIn('<title>RAM disk: ram0</title>', io.render_html(view))

    def test_lvm_capacities_use_actual_sector_size_and_preserve_unknowns(self):
        record = observed('block', 'nvme0n1', 'devices/controller/nvme0n1',
                          **{'queue/logical_block_size': '4096'})
        node = dict(kind='physical_volume', observations=record,
                    lvm_pv={'pv_size': '8192.00', 'pv_free': '0'})
        self.assertEqual(io.lvm_capacity_rows(node),
                         ['Size: 8.00 KiB = 2 * 4096', 'Free: 0.00 B = 0 * 4096'])
        for sector in ('4096', None):
            record['attributes']['queue/logical_block_size'] = io.fact(sector) if sector else io.unavailable()
            node['lvm_pv'] = {'pv_size': '123', 'pv_free': '<4096'}
            self.assertEqual(io.lvm_capacity_rows(node), ['Size: 123.00 B', 'Free: Unknown'])
        self.assertEqual(io.lvm_capacity_rows(dict(kind='volume_group')), ['Size: Unknown', 'Free: Unknown'])

    def test_vg_sector_arithmetic_requires_all_members_to_agree(self):
        for sectors in [('4096', '4096'), ('512', '4096'), ('4096', None)]:
            with self.subTest(sectors=sectors):
                disks, pvs = [], []
                for index, sector in enumerate(sectors):
                    disk = observed('block', 'disk' + str(index), 'devices/block/disk' + str(index),
                                    dev='8:' + str(index), size='16')
                    disk['attributes']['queue/logical_block_size'] = (
                        io.fact(sector, sources=[disk['path'] + '/queue/logical_block_size'])
                        if sector else io.unavailable())
                    disks.append(disk)
                    pvs.append(dict(pv_name='/dev/' + disk['name'], pv_uuid='pv' + str(index),
                                    vg_name='pool', vg_uuid='a' * 32, pv_size='8192', pv_free='4096',
                                    vg_size='16384', vg_free='8192', dev='8:' + str(index)))
                data = capture(disks)
                for missing in (False, True):
                    if missing:
                        pvs[1]['dev'] = ''
                    data['facts']['lvm'] = lvm_fact(pvs)
                    group = next(n for n in io.build_topology(data)['nodes'] if n['kind'] == 'volume_group')
                    rows = io.lvm_capacity_rows(group)
                    if sectors == ('4096', '4096') and not missing:
                        self.assertEqual(rows, ['Size: 16.00 KiB = 4 * 4096', 'Free: 8.00 KiB = 2 * 4096'])
                        self.assertEqual(len(group['logical_sector_size']['sources']), 2)
                    else:
                        self.assertEqual(rows, ['Size: 16.00 KiB', 'Free: 8.00 KiB'])

    def test_all_nvme_and_mmc_partitions_belong_to_device_enclosures(self):
        controller = pci()
        nvme = observed('nvme', 'nvme0', controller['path'] + '/nvme/nvme0', model='SSD')
        namespace = observed('block', 'nvme0n1', nvme['path'] + '/nvme0n1', nsid='1', size='4096')
        nvpart = observed('block', 'nvme0n1p1', namespace['path'] + '/nvme0n1p1', partition='1', start='2048', size='2048')
        host = observed('mmc_host', 'mmc0', 'devices/platform/mmc/mmc_host/mmc0')
        card = observed('mmc_card', 'mmc0:0001', host['path'] + '/mmc0:0001', type='MMC')
        area = observed('block', 'mmcblk0', card['path'] + '/block/mmcblk0', size='4096')
        mmpart = observed('block', 'mmcblk0p1', area['path'] + '/mmcblk0p1', partition='1', start='8192', size='1024')
        view = io.build_topology(capture([controller, nvme, namespace, nvpart, host, card, area, mmpart]))
        nodes = {n['id']: n for n in view['nodes']}
        partitions = [n for n in view['nodes'] if n['kind'] == 'partition']
        self.assertEqual(len(partitions), 2)
        self.assertEqual({nodes[n['parent']]['kind'] for n in partitions}, {'nvme_namespace', 'mmc_area'})
        self.assertTrue(all(not n.get('software') for n in partitions))
        for n in partitions:
            expected = 'Start: 1.00 MiB (sector 2048)' if n['name'] == 'nvme0n1p1' else 'Start: 4.00 MiB (sector 8192)'
            self.assertIn(expected, io.identification_rows(n))
        partitions[0]['observations']['attributes']['start'] = io.unavailable('permission_denied')
        self.assertIn('Start: Unavailable due to permission (sector Unknown)', io.identification_rows(partitions[0]))
        positions = io.diagram_layout(view)
        frames = io.diagram_groups(view, positions)
        for part, prefix in [(nvpart, 'NVMe controller'), (mmpart, 'MMC card')]:
            ident = next(n['id'] for n in partitions if n['name'] == part['name'])
            self.assertTrue(any(f['label'].startswith(prefix) and ident in f['members'] for f in frames))
        io.render_html(view)

    def test_partitions_of_virtual_block_devices_are_visible(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='4096')
        raid = observed('block', 'md0', 'devices/virtual/block/md0', size='4096', **{'md/level': 'raid1'})
        link(raid, 'slave:disk0', disk)
        part = observed('block', 'md0p1', raid['path'] + '/md0p1', partition='1', size='2048')
        view = io.build_topology(capture([disk, raid, part]))
        self.assertTrue(any(e['kind'] == 'containment' and next(n for n in view['nodes'] if n['id'] == e['child'])['name'] == 'md0p1'
                            for e in view['edges']))
        io.render_html(view)

    def test_compact_partition_rows_use_real_suffix_and_logical_sector_size(self):
        disk = observed('block', 'sda', 'devices/controller/block/sda', size='32768',
                        **{'queue/logical_block_size': '4096', 'udev/ID_FS_TYPE': 'bcache'})
        part = observed('block', 'sda2', disk['path'] + '/sda2', partition='2', start='2048', size='16384',
                        **{'queue/logical_block_size': '4096'})
        view = io.build_topology(capture([disk, part]))
        row = next(n for n in view['nodes'] if n['kind'] == 'partition')
        parent = next(n for n in view['nodes'] if n['id'] == row['embedded_in'])
        self.assertEqual(io.partition_line(row), '2: 8.00MiB/2048@1.00MiB/256')
        self.assertEqual(io.block_capacity_line(disk), '/dev/sda(bcache): 16.00MiB=4096*4096')
        positions = io.diagram_layout(view)
        a, b = positions[parent['id']], positions[row['id']]
        self.assertEqual(b['height'], 22)
        self.assertTrue(a['x'] < b['x'] and b['x'] + b['width'] < a['x'] + a['width'])
        self.assertTrue(a['y'] < b['y'] and b['y'] + b['height'] < a['y'] + a['height'])
        self.assertIn('rx="0"', io.render_html(view))
        nvpart = dict(row, name='nvme0n1p7', partition_suffix='p7')
        self.assertTrue(io.partition_line(nvpart).startswith('p7: '))

    def test_bcache_backing_partition_cache_roles_and_output_partitions(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='32768')
        backing = observed('block', 'disk0p2', disk['path'] + '/disk0p2', partition='2', start='2048', size='16384',
                           **{'bcache/state': 'dirty'})
        cache = observed('block', 'cache0', 'devices/controller/block/cache0', size='8192')
        cached = observed('block', 'cached0', 'devices/virtual/block/cached0', size='16000',
                          **{'bcache/cache_mode': 'writethrough [writeback] writearound none',
                             'bcache/state': 'dirty', 'bcache/running': '1', 'bcache/dirty_data': '4.0k'})
        part = observed('block', 'cached0p1', cached['path'] + '/cached0p1', partition='1', start='2048', size='8192')
        link(cached, 'bcache/dev', cached)
        link(backing, 'bcache/dev', cached)
        link(cached, 'slave:disk0p2', backing)
        link(cached, 'slave:cache0', cache)
        cached['links']['bcache/cache'] = io.fact('fs/bcache/set-01')
        cache['links']['bcache/set'] = io.fact('fs/bcache/set-01')
        data = capture([disk, backing, cache, cached, part])
        io.validate_capture(data)
        view = io.build_topology(data)
        outputs = [n for n in view['nodes'] if n['kind'] == 'bcache_device']
        self.assertEqual(len(outputs), 1)
        output = outputs[0]
        self.assertEqual(output['name'], 'cached0')
        names = {n['id']: n['name'] for n in view['nodes']}
        roles = {(names[e['parent']], e.get('role')) for e in view['edges'] if e['child'] == output['id']}
        self.assertEqual(roles, {('disk0p2', 'backing'), ('cache0', 'cache')})
        self.assertIn('Mode: writeback', io.identification_rows(output))
        self.assertIn('Running: Yes', io.identification_rows(output))
        self.assertIn('Dirty data: 4.0k', io.identification_rows(output))
        row = next(n for n in view['nodes'] if n['name'] == 'cached0p1')
        self.assertEqual(row['embedded_in'], output['id'])
        io.render_html(view)

    def test_uncached_bcache_retains_backing_and_permission_observations(self):
        backing = observed('block', 'disk0', 'devices/controller/block/disk0', size='16384')
        cached = observed('block', 'cached0', 'devices/virtual/block/cached0', size='16000',
                          **{'bcache/state': 'no cache', 'bcache/running': '1'})
        cached['attributes']['bcache/cache_mode'] = io.unavailable('permission_denied', [cached['path'] + '/bcache/cache_mode'])
        link(cached, 'bcache/dev', cached)
        link(backing, 'bcache/dev', cached)
        link(cached, 'slave:disk0', backing)
        view = io.build_topology(capture([backing, cached]))
        self.assertEqual(named_pairs(view), {('disk0', 'cached0')})
        output = next(n for n in view['nodes'] if n['kind'] == 'bcache_device')
        self.assertIn('Mode: Unavailable due to permission', io.identification_rows(output))
        self.assertIn('State: no cache', io.identification_rows(output))
        self.assertEqual(next(e['role'] for e in view['edges'] if e['child'] == output['id']), 'backing')

    def test_bcache_sysfs_collection_resolves_shared_backing_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backing = root / 'devices/controller/block/backing0'
            cache = root / 'devices/controller/block/cache0'
            output = root / 'devices/virtual/block/cached0'
            cache_set = root / 'fs/bcache/set-01'
            for path in (backing / 'bcache', cache / 'bcache', output / 'slaves', cache_set, root / 'class/block'):
                path.mkdir(parents=True, exist_ok=True)
            for path in (backing, cache, output):
                (root / 'class/block' / path.name).symlink_to(path)
            (output / 'bcache').symlink_to(backing / 'bcache')
            (backing / 'bcache/dev').symlink_to(output)
            (backing / 'bcache/cache').symlink_to(cache_set)
            (cache / 'bcache/set').symlink_to(cache_set)
            (backing / 'bcache/cache_mode').write_text('[writethrough] writeback')
            (backing / 'bcache/state').write_text('clean')
            for path in (backing, cache):
                (output / 'slaves' / path.name).symlink_to(path)
            data = io.collect(directory)
        io.validate_capture(data)
        records = {r['name']: r for r in data['facts']['records']}
        self.assertEqual(io.value(records['cached0']['links']['bcache/dev']), 'devices/virtual/block/cached0')
        self.assertEqual(io.value(records['cache0']['links']['bcache/set']), 'fs/bcache/set-01')
        view = io.build_topology(data)
        self.assertEqual(named_pairs(view), {('backing0', 'cached0'), ('cache0', 'cached0')})
        self.assertEqual(sum(n['kind'] == 'bcache_device' for n in view['nodes']), 1)

    def test_bond_mode_and_explicit_bridge_filtering_metadata(self):
        data = network_capture()
        bond_record = next(r for r in data['facts']['records'] if r['name'] == 'bond0')
        bond_record['attributes'].update(speed=io.fact('2500'), duplex=io.fact('full'), operstate=io.fact('up'))
        view = io.build_topology(data)
        bond = next(n for n in view['nodes'] if n['name'] == 'bond0')
        bridge = next(n for n in view['nodes'] if n['name'] == 'br0')
        vlan = next(n for n in view['nodes'] if n['name'] == 'br0.66')
        self.assertEqual(bond['label'], 'bond0 · 2.5 Gb/s · full · up')
        for node in (bridge, vlan):
            self.assertEqual(node['label'], node['name'])
        self.assertIn('VLAN ID: 66', io.identification_rows(vlan))
        bond['observations']['attributes']['bond_mode'] = io.fact('4')
        self.assertIn('Mode: 802.3ad (4)', io.identification_rows(bond))
        for raw, expected in [('0', 'Disabled'), ('1', 'Enabled')]:
            bridge['observations']['attributes']['bridge_vlan_filtering'] = io.fact(raw)
            self.assertIn('VLAN filtering: ' + expected, io.identification_rows(bridge))
        bridge['observations']['attributes']['bridge_vlan_filtering'] = io.unavailable('permission_denied')
        self.assertIn('VLAN filtering: Unavailable due to permission', io.identification_rows(bridge))

    def test_layout_preserves_hardware_and_packs_shared_nodes(self):
        data = network_capture()
        view = io.build_topology(data)
        positions = io.diagram_layout(view)
        hardware = {'nodes': [n for n in view['nodes'] if not n.get('software')],
                    'edges': [e for e in view['edges'] if e['kind'] != 'dependency']}
        self.assertEqual(io.diagram_layout(hardware), {n['id']: positions[n['id']] for n in hardware['nodes']})
        for a in positions.values():
            for b in positions.values():
                if a is not b and a['x'] == b['x']:
                    self.assertTrue(a['y'] + a['height'] <= b['y'] or b['y'] + b['height'] <= a['y'])
        rendered = io.render_html(view)
        self.assertEqual(rendered.count('data-edge-kind="dependency"'), 5)

    def test_common_domain_membership_and_mixed_domain_join(self):
        data = network_capture()
        view = io.build_topology(data)
        byname = {n['name']: n for n in view['nodes']}
        root = next(n for n in view['nodes'] if n['kind'] == 'pci_root')
        self.assertEqual(io.value(byname['bond0']['pci_domain']), root['id'])
        self.assertIsNone(io.value(byname['br0']['pci_domain']))
        self.assertIsNone(io.value(byname['br0.66']['pci_domain']))
        data['facts']['records'] = [r for r in data['facts']['records'] if r['name'] != 'tap0']
        local = io.build_topology(data)
        self.assertTrue(all(io.value(n['pci_domain']) == root['id'] for n in local['nodes'] if n.get('software')))
        positions = io.diagram_layout(local)
        domain = next(f for f in io.diagram_groups(local, positions) if f['kind'] == 'domain')
        self.assertTrue(all(n['id'] in domain['members'] for n in local['nodes'] if n.get('software')))
        second = pci('0001:01:00.0', 'devices/pci0001:00')
        port = observed('net', 'port2', second['path'] + '/net/port2', type='1')
        bridge = next(r for r in data['facts']['records'] if r['name'] == 'br0')
        link(port, 'master', bridge)
        data['facts']['records'].extend([second, port])
        mixed = io.build_topology(data)
        join = next(n for n in mixed['nodes'] if n['name'] == 'br0')
        self.assertIsNone(io.value(join['pci_domain']))
        self.assertEqual(len(join['provider_domains']), 2)
        positions = io.diagram_layout(mixed)
        for frame in io.diagram_groups(mixed, positions):
            if frame['kind'] == 'domain':
                self.assertNotIn(join['id'], frame['members'])
        providers = [positions[e['parent']] for e in mixed['edges'] if e['child'] == join['id']]
        self.assertEqual(positions[join['id']]['x'], max(p['x'] + p['width'] for p in providers) + io.DEPENDENCY_GAP)

    def test_local_placement_uses_provider_extent_and_join_routes_are_distinct(self):
        view = io.build_topology(network_capture())
        root = next(n for n in view['nodes'] if n['kind'] == 'pci_root')
        template = next(n for n in view['nodes'] if n['kind'] == 'network_interface')
        parent = root['id']
        for i in range(7):
            node = dict(template, id='deep:' + str(i), name='deep' + str(i), kind='block_device',
                        parent=parent, observations={})
            view['nodes'].append(node)
            view['edges'].append(dict(parent=parent, child=node['id'], kind='logical',
                                      current_rate=io.unavailable('not_applicable')))
            parent = node['id']
        positions = io.diagram_layout(view)
        bond = next(n for n in view['nodes'] if n['name'] == 'bond0')
        providers = [positions[e['parent']] for e in view['edges'] if e['child'] == bond['id']]
        self.assertEqual(positions[bond['id']]['x'], max(p['x'] + p['width'] for p in providers) + io.DEPENDENCY_GAP)
        self.assertLess(positions[bond['id']]['x'], positions['deep:6']['x'])
        ps = {'p': dict(x=0, y=100, width=300, height=100),
              'a': dict(x=396, y=200, width=300, height=100),
              'b': dict(x=396, y=400, width=300, height=100)}
        es = [dict(parent='p', child=ident, kind='dependency') for ident in ('a', 'b')]
        bends = io.dependency_bends(ps, es)
        self.assertEqual(bends['a'], bends['b'])
        ps['other'] = dict(x=0, y=600, width=300, height=100)
        es[1]['parent'] = 'other'
        bends = io.dependency_bends(ps, es)
        self.assertEqual(bends['a'], bends['b'])
        ps['level'] = dict(x=0, y=150, width=300, height=100)
        ps['straight'] = dict(x=396, y=150, width=300, height=100)
        straight = dict(parent='level', child='straight', kind='dependency')
        self.assertEqual(io.dependency_bends(ps, es + [straight]), bends)
        ps['other']['y'] = 150
        bends = io.dependency_bends(ps, es)
        self.assertNotEqual(bends['a'], bends['b'])

    def test_dependency_route_avoids_intervening_cards(self):
        positions = {'source': dict(x=0, y=0, width=300, height=100),
                     'target': dict(x=396, y=400, width=300, height=100),
                     'blocker': dict(x=280, y=150, width=200, height=100)}
        edge = dict(parent='source', child='target', kind='dependency')
        points = io.dependency_geometry(edge, positions)['points']
        box = positions['blocker']
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            hit = ((ay == by and box['y'] < ay < box['y'] + box['height']
                    and max(ax, bx) > box['x'] and min(ax, bx) < box['x'] + box['width'])
                   or (ax == bx and box['x'] < ax < box['x'] + box['width']
                       and max(ay, by) > box['y'] and min(ay, by) < box['y'] + box['height']))
            self.assertFalse(hit)

    def test_cycles_terminate_and_are_reported(self):
        data = network_capture()
        bond = next(r for r in data['facts']['records'] if r['name'] == 'bond0')
        bridge = next(r for r in data['facts']['records'] if r['name'] == 'br0')
        link(bridge, 'master', bond)
        view = io.build_topology(data)
        self.assertTrue(any('Cyclic' in n.get('notes', '') for n in view['nodes']))
        self.assertEqual(len(io.diagram_layout(view)), len(view['nodes']))

    def test_sysfs_links_collected_without_live_queries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('devices/block/disk0', 'devices/virtual/block/md0/slaves', 'class/block',
                         'devices/virtual/net/tap0', 'devices/virtual/net/br0', 'class/net'):
                (root / path).mkdir(parents=True, exist_ok=True)
            for name, target in [('disk0', 'devices/block/disk0'), ('md0', 'devices/virtual/block/md0')]:
                (root / 'class/block' / name).symlink_to(root / target)
            for name in ('tap0', 'br0'):
                (root / 'class/net' / name).symlink_to(root / 'devices/virtual/net' / name)
            (root / 'devices/virtual/net/tap0/master').symlink_to('../br0')
            (root / 'devices/virtual/net/br0/bridge').mkdir()
            (root / 'devices/virtual/net/br0/bridge/vlan_filtering').write_text('1')
            (root / 'devices/block/disk0/queue').mkdir()
            (root / 'devices/block/disk0/queue/logical_block_size').write_text('4096')
            (root / 'devices/block/disk0/disk0p1').mkdir()
            (root / 'devices/block/disk0/disk0p1/partition').write_text('1')
            (root / 'class/block/disk0p1').symlink_to(root / 'devices/block/disk0/disk0p1')
            (root / 'devices/virtual/block/md0/slaves/disk0').symlink_to(root / 'devices/block/disk0')
            with patch.object(io, 'route_links', side_effect=AssertionError('live query')), patch.object(io, 'lvm_report', side_effect=AssertionError('live LVM')):
                data = io.collect(directory)
            io.validate_capture(data)
            records = {r['name']: r for r in data['facts']['records']}
            self.assertEqual(io.value(records['md0']['links']['slave:disk0']), 'devices/block/disk0')
            self.assertEqual(io.value(records['tap0']['links']['master']), 'devices/virtual/net/br0')
            self.assertEqual(io.value(records['br0']['attributes']['bridge_vlan_filtering']), '1')
            self.assertNotIn('net_kind', records['br0']['attributes'])
            self.assertEqual(records['disk0p1']['attributes']['queue/logical_block_size']['status'], 'not_exposed')
            sector = records['disk0p1']['attributes']['parent/queue/logical_block_size']
            self.assertEqual(io.value(sector), '4096')
            self.assertEqual(sector['sources'], ['devices/block/disk0/queue/logical_block_size'])

    def test_route_dump_reads_kind_and_vlan_id(self):
        def attr(kind, body):
            raw = struct.pack('=HH', 4 + len(body), kind) + body
            return raw + bytes(-len(raw) % 4)
        messages, expected = [], {}
        for name, kind, ident, payload, fields in [
                ('bridge.67', 'vlan', 1, struct.pack('=H', 67), {'vlan_id': '67'}),
                ('bond0', 'bond', 1, bytes([2]), {'bond_mode': '2'}),
                ('bridge0', 'bridge', 7, bytes([1]), {'bridge_vlan_filtering': '1'})]:
            info = attr(1, kind.encode() + b'\0') + attr(2, attr(ident, payload))
            body = bytes(16) + attr(3, name.encode() + b'\0') + attr(18, info)
            messages.append(struct.pack('=IHHII', 16 + len(body), 16, 0, 1, 0) + body)
            expected[name] = dict(net_kind=kind, **fields)
        done = struct.pack('=IHHII', 16, 3, 0, 1, 0)
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.recv.side_effect = [b''.join(messages), done]
        with patch.object(io.socket, 'socket', return_value=sock):
            bodies = io.route_links()
            self.assertEqual([base64.b64decode(body) for body in bodies], [msg[16:] for msg in messages])
            self.assertEqual(io.link_data(io.message_fact(bodies, 'netlink/route/links')), expected)
        sock.send.assert_called_once()

    def test_lvm_absent_denied_and_invalid_reports(self):
        with patch.object(io.shutil, 'which', return_value=None):
            self.assertEqual(io.lvm_report('/selected-dev')['status'], 'not_exposed')
        with patch.object(io.shutil, 'which', return_value='/usr/bin/pvs'), patch.object(io.subprocess, 'run', side_effect=PermissionError(13, 'denied')):
            self.assertEqual(io.lvm_report('/selected-dev')['status'], 'permission_denied')
        data = capture()
        data['facts']['lvm'] = io.fact('[{"pv_name":12}]')
        with self.assertRaises(ValueError):
            io.validate_capture(data)

    @unittest.skipUnless(shutil.which('node'), 'optional offline UI check requires Node.js')
    def test_embedded_partition_search_collapse_and_downstream_attachment(self):
        disk = observed('block', 'disk0', 'devices/controller/block/disk0', size='32768')
        part = observed('block', 'disk0p1', disk['path'] + '/disk0p1', partition='1', start='2048', size='16384')
        leaf = observed('block', 'disk0p2', disk['path'] + '/disk0p2', partition='2', start='18432', size='8192')
        raid = observed('block', 'md0', 'devices/virtual/block/md0', size='16384', **{'md/level': 'raid1'})
        dm = observed('block', 'dm-0', 'devices/virtual/block/dm-0', size='16384',
                      **{'dm/name': 'encrypted', 'dm/uuid': 'crypt-id'})
        link(raid, 'slave:disk0p1', part)
        link(dm, 'slave:disk0', disk)
        view = io.build_topology(capture([disk, part, leaf, raid, dm]))
        document = io.render_html(view)
        svg = ET.fromstring(re.search(r'<svg.*?</svg>', document, re.S)[0])
        for node in view['nodes']:
            if node['name'] not in ('disk0', 'disk0p1', 'disk0p2'):
                continue
            group = next(e for e in svg.iter() if e.get('data-node-id') == node['id'])
            toggles = [e for e in group if e.get('class') == 'toggle']
            self.assertEqual(len(toggles), 0 if node['name'] == 'disk0p2' else 1)
        payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
        checks = r"""
const row=data.nodes.find(n=>n.kind==='partition'),owner=byId.get(row.embedded_in),consumer=data.nodes.find(n=>n.kind==='raid_array');
for(const n of data.nodes){const p=expected[n.id];assert.equal(nodeElements.get(n.id).attributes.transform,'translate('+p.x+' '+p.y+')');}
const containment=data.edges.findIndex(e=>e.kind==='containment');assert.equal(edgeElements[containment].style.display,'none');
const direct=data.nodes.find(n=>n.kind==='mapped_block');
const toggle=nodeElements.get(row.id).querySelector('.toggle');toggle.closest=()=>nodeElements.get(row.id);
const click=()=>svg.listeners.click({target:{closest:selector=>selector==='.toggle'?toggle:null}});
click();assert.equal(nodeElements.get(row.id).style.display,'');assert.equal(nodeElements.get(consumer.id).style.display,'none');
assert.equal(nodeElements.get(direct.id).style.display,'');
assert.equal(Number(nodeElements.get(owner.id).querySelector('.device-shape').attributes.height),expected[owner.id].height);
click();assert.equal(nodeElements.get(consumer.id).style.display,'');
collapsed.add(owner.id);relayout();assert.equal(nodeElements.get(row.id).style.display,'none');assert.equal(nodeElements.get(consumer.id).style.display,'none');
assert.equal(nodeElements.get(direct.id).style.display,'none');
const shortHeight=Number(nodeElements.get(owner.id).querySelector('.device-shape').attributes.height);
assert.equal(shortHeight,data.nodeHeights[owner.id]-8-owner.partition_rows.length*data.constants.partitionPitch);
assert.ok(shortHeight<expected[owner.id].height);
const search=document.getElementById('search');search.value='md0';relayout();
for(const n of [owner,row,consumer])assert.equal(nodeElements.get(n.id).style.display,'');
showDetails(row.id);assert.equal(JSON.parse(document.getElementById('inspector-data').textContent).observations.name,'disk0p1');
search.value='';collapsed=new Set();relayout();
assert.equal(Number(nodeElements.get(owner.id).querySelector('.device-shape').attributes.height),expected[owner.id].height);
for(const n of data.nodes){const p=expected[n.id];assert.equal(nodeElements.get(n.id).attributes.transform,'translate('+p.x+' '+p.y+')');}
document.getElementById('collapse').onclick();assert.ok(collapsed.has(row.id));document.getElementById('expand').onclick();
"""
        result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                input=json.dumps(dict(data=payload, script=io.JS, graphChecks=checks, expected=io.diagram_layout(view))),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('node'), 'optional offline UI check requires Node.js')
    def test_graph_ui_shared_collapse_search_and_details(self):
        view = io.build_topology(network_capture())
        document = io.render_html(view)
        payload = json.loads(re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>', document, re.S)[1])
        checks = r'''
const named=name=>data.nodes.find(n=>n.name===name).id;
const visible=name=>nodeElements.get(named(name)).style.display!=='none';
assert.ok(visible('br0.66'));
collapsed.add(named('port0'));relayout();assert.ok(visible('bond0'));
const hiddenEdge=data.edges.findIndex(e=>e.parent===named('port0')&&e.child===named('bond0'));
assert.equal(edgeElements[hiddenEdge].style.display,'none');
collapsed.add(named('port1'));relayout();assert.equal(visible('bond0'),false);
assert.ok(visible('br0'),'Orphan provider retains a joined consumer');
collapsed.add(named('tap0'));relayout();assert.equal(visible('br0'),false);
const search=document.getElementById('search');search.value='br0.66';relayout();
for(const name of ['port0','port1','tap0','bond0','br0','br0.66'])assert.ok(visible(name));
assert.equal([...edgeElements].filter(e=>e.style.display==='none').length,0);
showDetails(named('br0'));
const details=JSON.parse(document.getElementById('inspector-data').textContent);
assert.equal(details.connections.length,3);
search.value='';collapsed=new Set();relayout();
for(const n of data.nodes){const transform=nodeElements.get(n.id).attributes.transform;
assert.equal(transform,'translate('+expected[n.id].x+' '+expected[n.id].y+')');}
'''
        positions = io.diagram_layout(view)
        bends = io.dependency_bends(positions, view['edges'])
        paths = {i: io.dependency_geometry(e, positions, bends.get(e['child']))['paths'][0]
                 for i, e in enumerate(view['edges']) if e['kind'] == 'dependency'}
        checks += ('const paths=' + json.dumps(paths) + ';' + r"""
for(const [index,path]of Object.entries(paths)){
 const coordinates=text=>text.match(/[-+]?\d*\.?\d+/g).map(Number);
 assert.deepEqual(coordinates(edgeElements[index].querySelector('.link-stroke').attributes.d),coordinates(path));
}
""")
        result = subprocess.run(['node', str(Path(__file__).with_name('ui_harness.js'))],
                                input=json.dumps({'data': payload, 'script': io.JS, 'graphChecks': checks,
                                                  'expected': io.diagram_layout(view)}),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
