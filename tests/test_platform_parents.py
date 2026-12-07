"""Observed native platform devices remain in controller ancestry."""
import json
import re
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET

import iotree as io
from tests.test_core import capture, record


class PlatformParentTests(unittest.TestCase):
    def test_usb_host_maximums_appear_on_native_controllers_and_root_hubs(self):
        controller = 'devices/platform/usb-host'
        usb2 = record('usb', 'usb1', controller + '/usb1', speed='480')
        usb3 = record('usb', 'usb2', controller + '/usb2', speed='10000', rx_lanes='2', tx_lanes='2')
        device = record('usb', '2-1', usb3['path'] + '/2-1', speed='5000')
        result = subprocess.run([sys.executable, '-B', 'iotree.py', '--replay', '/dev/stdin'],
                                input=json.dumps(capture([usb2, usb3, device])), text=True,
                                capture_output=True, timeout=15, check=True)
        payload = re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                            result.stdout, re.S)
        diagram = json.loads(payload[1])
        nodes = {node['name']: node for node in diagram['nodes']}
        edges = {edge['child']: edge for edge in diagram['edges']}
        for name, speed in [('usb1', 480_000_000), ('usb2', 10_000_000_000)]:
            node = nodes[name]
            self.assertEqual(node['max_rate']['value'], speed)
            self.assertEqual(edges[node['id']]['current_rate']['status'], 'not_applicable')
        self.assertEqual(nodes['usb-host']['max_rate']['value'], 10_000_000_000)
        edge = edges[nodes['2-1']['id']]
        self.assertEqual(edge['current_rate']['value'], 5_000_000_000)
        self.assertEqual(edge['parent_max_rate']['value'], 10_000_000_000)
        self.assertEqual(edge['device_max_rate']['status'], 'not_exposed')
        self.assertEqual(result.stdout.count('>Max: 10 Gb/s</text>'), 2)
        self.assertIn('>Max: 480 Mb/s</text>', result.stdout)

    def test_usb_device_controller_and_role_without_network_functions(self):
        controller = 'devices/platform/soc/usb'
        port = 'devices/platform/soc/padctl/usb2-0'
        firmware = 'firmware/devicetree/base/soc/padctl'
        udc = record('usb_udc', 'udc0', controller + '/udc/udc0', is_otg='0')
        udc['links'] = {
            'device': io.fact(controller),
            'supplier:phy:usb2/of_node': io.fact(firmware + '/pads/usb2/lanes/usb2-0'),
        }
        role = record('usb_role', 'switch', port + '/usb_role/switch', role='device')
        role['links'] = {'device': io.fact(port), 'port_of_node': io.fact(firmware + '/ports/usb2-0')}
        gadget = record('usb_gadget', 'gadget.0', controller + '/gadget.0')
        result = subprocess.run([sys.executable, '-B', 'iotree.py', '--replay', '/dev/stdin'],
                                input=json.dumps(capture([udc, role, gadget])), text=True,
                                capture_output=True, timeout=15, check=True)
        payload = re.search(r'<script id="diagram-data" type="application/json">(.*?)</script>',
                            result.stdout, re.S)
        nodes = {node['sysfs_path']: node for node in json.loads(payload[1])['nodes']}
        self.assertEqual(nodes[controller]['kind'], 'usb_controller')
        self.assertEqual(nodes[gadget['path']]['parent'], nodes[controller]['id'])
        self.assertNotIn(port, nodes)
        self.assertIn('>Dual role: device</text>', result.stdout)

    def test_shared_platform_parent_and_generated_controller_are_drawn(self):
        base = 'devices/platform/ab000000.wrapper'
        child = base + '/generated-host.7.auto'
        roots = [record('usb', 'usb' + str(n), child + '/usb' + str(n),
                        idVendor='1d6b', idProduct='0002', speed='480') for n in (1, 2)]
        data = capture(roots)
        data['facts']['ancestors'] = {
            base: {'subsystem': io.fact('bus/platform'), 'driver': io.fact('bus/platform/drivers/wrapper'),
                   'iommu_group': io.fact('kernel/iommu_groups/3')},
            child: {'subsystem': io.fact('bus/platform'), 'driver': io.fact('bus/platform/drivers/host')},
            base + '/administrative': {'subsystem': io.unavailable()},
        }
        view = io.build_topology(data)
        nodes = {n['sysfs_path']: n for n in view['nodes']}
        self.assertEqual(nodes[base]['parent'], 'system')
        self.assertEqual(nodes[child]['parent'], nodes[base]['id'])
        self.assertEqual(io.device_type(nodes[base])[0], 'USB wrapper')
        self.assertEqual(nodes[base]['functions'], {'USB controller': [nodes[child]['id']]})
        self.assertEqual(io.value(nodes[base]['driver']), 'wrapper')
        self.assertEqual(io.value(nodes[base]['iommu_group']), 3)
        self.assertEqual(sum(n['sysfs_path'] == base for n in view['nodes']), 1)
        for root in roots:
            self.assertEqual(nodes[root['path']]['parent'], nodes[child]['id'])
        edge = next(e for e in view['edges'] if e['child'] == nodes[child]['id'])
        self.assertEqual(edge['kind'], 'logical')
        self.assertEqual(edge['current_rate']['status'], 'not_applicable')
        self.assertNotIn(base + '/administrative', nodes)
        frames = io.diagram_groups(view, io.diagram_layout(view))
        self.assertFalse(any(f['members'] == [nodes[base]['id']] or
                             (nodes[base]['id'] in f['members'] and f['kind'] == 'bundle') for f in frames))
        self.assertTrue(any(nodes[child]['id'] in f['members'] and f['label'] == 'USB controller · devices' for f in frames))
        self.assertFalse(nodes[base].get('software', False))
        document = io.render_html(view)
        svg = ET.fromstring(document[document.index('<svg'):document.index('</svg>') + 6])
        cards = {e.get('data-node-id'): e for e in svg.iter() if e.get('class') == 'device-node'}
        for node in (nodes[base], nodes[child]):
            shape = next(e for e in cards[node['id']] if e.get('class') == 'device-shape')
            self.assertIsNone(shape.get('stroke-dasharray'))

    def test_nested_unbound_platform_devices_are_retained(self):
        base = 'devices/platform/aa000000.bus'
        wrapper = base + '/wrapper'
        owner = wrapper + '/bb000000.mmc'
        data = capture([record('mmc_host', 'mmc0', owner + '/mmc_host/mmc0')])
        data['facts']['ancestors'] = {
            path: {'subsystem': io.fact('bus/platform'),
                   'driver': io.fact('bus/platform/drivers/controller') if path == owner else io.unavailable()}
            for path in (base, wrapper, owner)}
        view = io.build_topology(data)
        nodes = {n['sysfs_path']: n for n in view['nodes']}
        self.assertEqual(nodes[wrapper]['parent'], nodes[base]['id'])
        self.assertEqual(nodes[owner]['parent'], nodes[wrapper]['id'])
        self.assertEqual(nodes[base]['parent'], 'system')

    def test_homogeneous_wrapper_chain_propagates_role(self):
        base = 'devices/platform/aa000000.bus'
        wrapper = base + '/wrapper'
        child = wrapper + '/generated-host.0.auto'
        data = capture([record('usb', 'usb1', child + '/usb1', idVendor='1d6b', idProduct='0002')])
        data['facts']['ancestors'] = {
            path: {'subsystem': io.fact('bus/platform'),
                   'driver': io.fact('bus/platform/drivers/host') if path == child else io.unavailable()}
            for path in (base, wrapper, child)}
        view = io.build_topology(data)
        nodes = {n['sysfs_path']: n for n in view['nodes']}
        self.assertEqual(io.device_type(nodes[wrapper])[0], 'USB wrapper')
        self.assertEqual(io.device_type(nodes[base])[0], 'USB wrapper')
        self.assertEqual(nodes[base]['wrapper_role'], 'USB controller')

    def test_mixed_platform_bus_is_not_a_controller_wrapper(self):
        base = 'devices/platform/soc'
        usb = base + '/usb-host'
        mmc = base + '/storage-host'
        data = capture([record('usb', 'usb1', usb + '/usb1', idVendor='1d6b', idProduct='0002'),
                        record('mmc_host', 'mmc0', mmc + '/mmc_host/mmc0')])
        data['facts']['ancestors'] = {
            path: {'subsystem': io.fact('bus/platform'), 'driver': io.fact('bus/platform/drivers/owner')}
            for path in (base, usb, mmc)}
        view = io.build_topology(data)
        node = next(n for n in view['nodes'] if n['sysfs_path'] == base)
        self.assertEqual(set(node['functions']), {'USB controller', 'SD/MMC controller'})
        self.assertNotIn('wrapper_role', node)
        self.assertEqual(io.device_type(node)[0], 'Platform device')
