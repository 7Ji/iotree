import base64
import errno
from html.parser import HTMLParser
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch

import iotree as io


class StringTests(unittest.TestCase):
    def test_exact_affix_removal_preserves_other_characters(self):
        for text, affix, expected in [('0x0x12', '0x', '0x12'),
                                      ('0012', '0x', '0012'), ('abc', '', 'abc'),
                                      ('abc', 'abcd', 'abc')]:
            self.assertEqual(io.remove_prefix(text, affix), expected)
        for text, affix, expected in [('path/sas_port/port-1', '/sas_port/port-1', 'path'),
                                      ('abcabc', 'abc', 'abc'), ('abc', '', 'abc'),
                                      ('abc', 'abcd', 'abc')]:
            self.assertEqual(io.remove_suffix(text, affix), expected)


class VisibleText(HTMLParser):
    def __init__(self, document):
        super().__init__(convert_charrefs=True)
        self.parts, self.skip = [], 0
        self.feed(document)

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def record(kind, kernel_name, path, **attrs):
    keys = list(dict.fromkeys(io.INDEXES[kind][1].split() + list(attrs)))
    return {"kind": kind, "name": kernel_name, "path": path, "id_label": "",
            "attributes": {key: io.fact(attrs[key], sources=[path + "/" + key]) if key in attrs
                           else io.unavailable(sources=[path + "/" + key]) for key in keys},
            "links": {"driver": io.unavailable(), "iommu_group": io.unavailable(), "device": io.unavailable()}}


def capture(records=(), root=False, services=()):
    return {"target": "synthetic",
            "mode": "rootful" if root else "rootless", "effective_uid": 0 if root else 1000,
            "cap_eff": "00200000" if root else "00000000", "captured_at": "2026-11-24T00:00:00+00:00", "kernel_release": "test",
            "facts": {"records": list(records), "ancestors": {}, "pcie_services": list(services), "errors": []}}


def pci(name="0000:01:00.0", parent="devices/pci0000:00/0000:00:01.1", **attrs):
    result = record("pci", name, parent + "/" + name, vendor="0x1234", device="0x5678", **attrs)
    result["attributes"]["config"] = io.unavailable(sources=[result["path"] + "/config"])
    return result


class InterpretationTests(unittest.TestCase):
    def test_ata_identity_and_visible_device_fields(self):
        path = 'devices/platform/sata/ata1'
        words = [0] * 256
        for start, end, label in ((10, 20, 'SERIAL123'), (23, 27, 'FW01'), (27, 47, 'ATA TEST DISK')):
            raw = label.encode().ljust((end-start)*2, b' ')
            words[start:end] = [int.from_bytes(raw[i:i+2], 'big') for i in range(0, len(raw), 2)]
        diskpath = path + '/host0/target0:0:0/0:0:0:0'
        records = [record('ata_port', 'ata1', path),
                   record('ata_device', 'dev1.0', path + '/dev1.0', id=' '.join(f'{w:04x}' for w in words)),
                   record('scsi_device', '0:0:0:0', diskpath, model='ATA TEST DISK'),
                   record('block', 'sda', diskpath + '/block/sda', size='2097152'),
                   record('usb', 'usb1', 'devices/platform/usb1', idVendor='1234', idProduct='5678', serial='USB123')]
        view = io.build_topology(capture(records))
        disk = next(n for n in view['nodes'] if n['kind'] == 'scsi_device')
        self.assertEqual(io.value(disk['ata_identity']['model']), 'ATA TEST DISK')
        self.assertEqual(io.identification_rows(disk), ['Serial: SERIAL123', 'FW: FW01'])
        document = io.render_html(view)
        self.assertIn('ID: 1234:5678', document)
        self.assertIn('Serial: USB123', document)
        self.assertIn('/dev/sda: 1.00 GiB', document)
        svg = ET.fromstring(document[document.index('<svg id="diagram"'):document.index('</svg>') + 6])
        summary = next(e for e in svg.iter() if e.get('class') == 'block-summary')
        self.assertEqual(summary.get('fill'), '#475569')
        self.assertIn('/dev/sda: 1.00 GiB', ''.join(summary.itertext()))
        self.assertNotIn('ATA TEST DISK', ''.join(summary.itertext()))
        self.assertNotIn('Size: 1.00 GiB', document)

    def test_ethernet_interfaces_keep_network_speed_separate_from_pcie(self):
        dev = pci(max_link_speed='8 GT/s PCIe', max_link_width='1')
        dev['links']['iommu_group'] = io.fact('kernel/iommu_groups/9')
        path = dev['path'] + '/net/'
        interfaces = [record('net', 'eth0', path + 'eth0', type='1', speed='2500', carrier='1', duplex='full', operstate='up'),
                      record('net', 'eth1', path + 'eth1', type='1', speed='-1', carrier='0'),
                      record('net', 'veth0', 'devices/virtual/net/veth0', type='1', speed='10000')]
        view = io.build_topology(capture([dev, *interfaces]))
        ports = [n for n in view['nodes'] if n['kind'] == 'network_interface']
        self.assertEqual([n['name'] for n in ports], ['eth0', 'eth1'])
        self.assertEqual(io.value(ports[0]['current_rate']), 2_500_000_000)
        self.assertEqual(ports[1]['current_rate']['status'], 'inactive')
        self.assertEqual(ports[0]['max_rate']['status'], 'not_exposed')
        self.assertEqual(io.value(ports[0]['iommu_group']), 9)
        self.assertTrue(all(n['parent'].startswith('pci:') for n in ports))
        self.assertTrue(all(e['kind'] == 'logical' for e in view['edges'] if e['child'] in {n['id'] for n in ports}))
        self.assertIn('2.5 Gb/s', io.render_html(view))
        self.assertIn('>2.5 Gb/s · full · up</text>', io.render_html(view))

    def config(self, length=256):
        raw = bytearray(length)
        raw[6] = 16
        raw[0x34] = 0x40
        if length > 64:
            raw[0x40] = 0x10
            raw[0x42] = 2
            raw[0x4c:0x50] = (3 | (16 << 4)).to_bytes(4, "little")
            raw[0x52:0x54] = (3 | (8 << 4)).to_bytes(2, "little")
        return io.fact(base64.b64encode(raw).decode(), sources=["config"], reported_size=4096, bytes_read=length)

    def test_pcie_legacy_maximum_recovers_unknown_text(self):
        dev = pci(max_link_speed="Unknown", max_link_width="16")
        dev["attributes"]["config"] = self.config()
        info = io.pcie_info(dev, capture(root=True))
        self.assertEqual(io.value(info["maximum_speed_gtps"]), 8)
        self.assertEqual(io.value(info["maximum_width"]), 16)
        self.assertEqual(io.value(info["current_width"]), 8)
        self.assertEqual(io.value(io.aggregate(info["maximum_speed_gtps"], info["maximum_width"])), 128_000_000_000)

    def test_silent_permission_truncation_preserves_known_width(self):
        dev = pci(max_link_speed="Unknown", max_link_width="16")
        dev["attributes"]["config"] = self.config(64)
        info = io.pcie_info(dev, capture())
        self.assertEqual(info["maximum_speed_gtps"]["status"], "permission_denied")
        self.assertEqual(io.value(info["maximum_width"]), 16)
        self.assertEqual(io.aggregate(info["maximum_speed_gtps"], info["maximum_width"])["status"], "permission_denied")

    def test_legitimate_root_256_bytes_not_permission_denied(self):
        dev = pci()
        dev["attributes"]["config"] = self.config()
        self.assertEqual(io.pcie_info(dev, capture(root=True))["port_type"]["status"], "known")

    def test_capability_cycle_is_bounded(self):
        raw = bytearray(256)
        raw[6], raw[0x34], raw[0x40], raw[0x41] = 16, 64, 9, 64
        dev = pci()
        dev["attributes"]["config"] = io.fact(base64.b64encode(raw).decode(), sources=["config"])
        self.assertEqual(io.pcie_info(dev, capture(root=True))["port_type"]["status"], "not_exposed")

    def test_width_zero_is_inactive(self):
        self.assertEqual(io.aggregate(io.fact(2.5), io.fact(0), inactive_zero=True)["status"], "inactive")

    def test_mmc_actual_clock_decoded_width_and_ddr(self):
        item = io.fact("clock:\t200000000 Hz\nactual clock:\t125000000 Hz\nbus width:\t3 (8 bits)\ntiming spec:\t10 (mmc HS400 enhanced strobe)", sources=["kernel/debug/mmc0/ios"])
        self.assertEqual(io.value(io.mmc_rate(item)), 2_000_000_000)
        self.assertEqual(io.mmc_rate(item)["clock_basis"], "actual")
        item["value"] = item["value"].replace("125000000", "0")
        self.assertEqual(io.mmc_rate(item)["status"], "inactive")

    def test_mmc_sdr_unknown_and_permission(self):
        item = io.fact("clock: 100000000 Hz\nactual clock: 75000000 Hz\nbus width: 2 (4 bits)\ntiming spec: 6 (sd uhs SDR104)")
        self.assertEqual(io.value(io.mmc_rate(item)), 300_000_000)
        item["value"] = item["value"].replace("sd uhs SDR104", "future timing")
        self.assertEqual(io.mmc_rate(item)["status"], "unknown")
        self.assertEqual(io.mmc_rate(io.unavailable("permission_denied"))["status"], "permission_denied")

    def test_usb_aggregate_speed_is_not_multiplied_by_lanes(self):
        root = record("usb", "usb1", "devices/platform/xhci/usb1", idVendor="1d6b", idProduct="0003", speed="10000")
        dev = record("usb", "1-1", root["path"] + "/1-1", idVendor="1234", idProduct="0001", speed="10000", rx_lanes="2", tx_lanes="2")
        view = io.build_topology(capture([root, dev]))
        node = next(n for n in view["nodes"] if n["name"] == "1-1")
        self.assertEqual(io.value(node["current_rate"]), 10_000_000_000)
        self.assertEqual(node["max_rate"]["status"], "not_exposed")

    def test_independent_pci_groups_and_usb_inheritance(self):
        parent = pci("0000:00:01.1", "devices/pci0000:00", current_link_speed="8 GT/s PCIe", current_link_width="4")
        child = pci(current_link_speed="8 GT/s PCIe", current_link_width="4")
        parent["links"]["iommu_group"] = io.fact("kernel/iommu_groups/1")
        child["links"]["iommu_group"] = io.fact("kernel/iommu_groups/22")
        usb = record("usb", "usb1", child["path"] + "/usb1", idVendor="1d6b", idProduct="0002", speed="480")
        view = io.build_topology(capture([parent, child, usb], services=["0000:00:01.1:pcie001"]))
        groups = {n["name"]: io.value(n["iommu_group"]) for n in view["nodes"]}
        self.assertEqual((groups[parent["name"]], groups[child["name"]], groups["usb1"]), (1, 22, 22))

    def test_scsi_class_suffix_and_block_alias_are_not_duplicate_disks(self):
        path = "devices/platform/controller/host0/target0:0:0/0:0:0:0"
        lun = record("scsi_device", "0:0:0:0", path + "/scsi_device/0:0:0:0", model="Disk")
        block = record("block", "sda", path + "/block/sda", size="100")
        data = capture([lun, block])
        view = io.build_topology(data)
        disk = next(n for n in view["nodes"] if n["kind"] == "scsi_device")
        self.assertEqual(disk["block_devices"], ["sda"])
        self.assertFalse(any(n["kind"] == "block_device" for n in view["nodes"]))
        self.assertTrue(data["facts"]["records"][0]["path"].endswith("scsi_device/0:0:0:0"))

    def test_nvme_namespace_belongs_to_endpoint_not_upstream_bridge(self):
        endpoint = pci()
        controller_path = endpoint["path"] + "/nvme/nvme0"
        controller = record("nvme", "nvme0", controller_path, model="Disk")
        block = record("block", "nvme0n1", controller_path + "/nvme0n1", nsid="1", size="100")
        view = io.build_topology(capture([endpoint, controller, block]))
        namespace = next(n for n in view["nodes"] if n["kind"] == "nvme_namespace")
        owner = next(n for n in view["nodes"] if n.get("address") == endpoint["name"])
        self.assertEqual(namespace["parent"], owner["id"])
        self.assertNotIn('nvme0', owner['label'])
        self.assertIn('Model: Disk', io.identification_rows(owner))
        document = io.render_html(view)
        svg = ET.fromstring(document[document.index('<svg id="diagram"'):document.index('</svg>') + 6])
        controller_box = next(e for e in svg.iter() if e.get('data-node-id') == owner['id'])
        self.assertFalse(any('NVMe: ' in ''.join(e.itertext()) for e in controller_box if e.tag.endswith('}text')))
        box = next(e for e in svg.iter() if e.get('data-node-id') == namespace['id'])
        texts = [e for e in box if e.tag.endswith('}text')]
        self.assertEqual(sum(e.text == 'nvme0n1' for e in texts), 1)
        self.assertTrue(any('/dev/nvme0n1:' in ''.join(e.itertext()) for e in texts))
        self.assertEqual(sum(e.get('class') == 'block-summary' for e in texts), 1)

    def test_pci_mmc_host_and_flattened_boot_areas(self):
        endpoint = pci()
        host_path = endpoint["path"] + "/mmc_host/mmc0"
        card_path = host_path + "/mmc0:0001"
        host = record("mmc_host", "mmc0", host_path)
        host["attributes"]["ios"] = io.unavailable("permission_denied", ["kernel/debug/mmc0/ios"])
        card = record("mmc_card", "mmc0:0001", card_path, name="test")
        user = record("block", "mmcblk0", card_path + "/block/mmcblk0", size="100")
        boot = record("block", "mmcblk0boot0", user["path"] + "/mmcblk0boot0", size="10")
        view = io.build_topology(capture([endpoint, host, card, user, boot]))
        by_name = {n["name"]: n for n in view["nodes"]}
        self.assertEqual(by_name["mmc0"]["parent"], by_name[endpoint["name"]]["id"])
        self.assertEqual(by_name["mmcblk0boot0"]["parent"], by_name["mmc0:0001"]["id"])
        self.assertEqual(by_name["mmc0:0001"]["current_rate"]["status"], "permission_denied")


class CollectionTests(unittest.TestCase):
    def test_absolute_sysfs_link_rebases_without_host_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "devices/example").mkdir(parents=True)
            (root / "devices/example/speed").write_text("480\n")
            (root / "bus").mkdir()
            (root / "bus/device").symlink_to("/sys/devices/example")
            fs = io.Sysfs(root)
            self.assertEqual(io.value(fs.read("bus/device/speed")), "480")
            self.assertEqual(fs.read("bus/device/missing")["status"], "not_exposed")

    def test_denial_is_not_absence_and_root_does_not_hide_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "attribute"
            path.write_text("x")
            fs = io.Sysfs(directory)
            with patch.object(Path, "open", side_effect=PermissionError(errno.EACCES, "denied")):
                result = fs.read("attribute")
            self.assertEqual(result["status"], "permission_denied")
            view = io.build_topology(capture(root=True))
            view["collection_errors"] = [result]
            with self.assertLogs('iotree', level='WARNING') as logged:
                io.log_diagnostics(view)
            self.assertNotIn(io.ROOTLESS_WARNING, '\n'.join(logged.output))
            self.assertIn("unavailable due to permission", '\n'.join(logged.output))

    def test_escape_outside_selected_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "escape").symlink_to("/etc/passwd")
            self.assertEqual(io.Sysfs(directory).read("escape")["status"], "permission_denied")


class RenderingTests(unittest.TestCase):
    def test_all_enclosure_titles_anchor_to_final_upper_left(self):
        positions = {'short': {'x': 0, 'y': 80, 'width': 300, 'height': 38},
                     'tall': {'x': 372, 'y': 0, 'width': 300, 'height': 198}}
        for kind in ('domain', 'iommu', 'bundle'):
            with self.subTest(kind=kind):
                bounds = io.frame_bounds(list(positions), positions, kind, 'Enclosure title')
                io.reserve_nested_titles([{'kind': kind, 'members': list(positions),
                                           'label': 'Enclosure title', 'bounds': bounds}])
                self.assertEqual(bounds['title_x'], bounds['x'] + 9)
                self.assertEqual(bounds['title_y'], bounds['y'] + 16)

    def test_long_summary_is_complete_and_height_follows_content(self):
        view = io.build_topology(capture([pci()]))
        node = next(n for n in view['nodes'] if n['kind'] == 'pci')
        summary = ' '.join('description' + str(i) for i in range(24))
        node['label'] = node['name'] + ' ' + summary
        content = io.device_content(node)
        rows = [r for r in content['rows'] if r['kind'] == 'summary']
        self.assertGreater(len(rows), 2)
        self.assertEqual(' '.join(r['text'] for r in rows), summary)
        self.assertGreater(content['height'], rows[-1]['y'])
        self.assertNotIn('paint-order:stroke', io.CSS)

    def test_domain_contains_nested_group_outside_its_title_area(self):
        positions = {'root': {'x': 0, 'y': 50, 'width': 300, 'height': 38},
                     'port': {'x': 372, 'y': 0, 'width': 300, 'height': 138}}
        outer = io.frame_bounds(list(positions), positions, 'domain', 'PCI domain · devices')
        inner = io.frame_bounds(['port'], positions, 'iommu', 'IOMMU group 8')
        frames = [{'kind': 'domain', 'label': 'PCI domain · devices', 'members': list(positions), 'bounds': outer},
                  {'kind': 'iommu', 'label': 'IOMMU group 8', 'members': ['port'], 'bounds': inner}]
        io.reserve_nested_titles(frames)
        self.assertLessEqual(outer['y'], inner['y'] - 6)
        self.assertGreaterEqual(outer['y'] + outer['height'], inner['y'] + inner['height'] + 6)

    def test_outer_iommu_title_has_real_clearance_above_controller(self):
        positions = {'controller': {'x': 0, 'y': 100, 'width': 300, 'height': 70},
                     'device': {'x': 372, 'y': 116, 'width': 300, 'height': 38}}
        members = list(positions)
        inner = io.frame_bounds(members, positions, 'bundle', 'USB controller · devices')
        outer = io.frame_bounds(members, positions, 'iommu', 'IOMMU group 22')
        simple_top = outer['y']
        io.reserve_nested_titles([{'kind': 'iommu', 'label': 'IOMMU group 22', 'members': members, 'bounds': outer},
                                  {'kind': 'bundle', 'label': 'USB controller · devices', 'members': members, 'bounds': inner}])
        self.assertGreaterEqual(inner['y'] - outer['title_y'], 8)
        self.assertLess(outer['y'], simple_top)

    def test_neighboring_iommu_enclosures_have_clearance(self):
        devices = []
        for group in range(1, 4):
            dev = pci(f'0000:00:0{group}.0', 'devices/pci0000:00')
            dev['links']['iommu_group'] = io.fact(f'kernel/iommu_groups/{group}')
            devices.append(dev)
        view = io.build_topology(capture(devices))
        frames = sorted((f for f in io.diagram_groups(view, io.diagram_layout(view))
                         if f['kind'] == 'iommu'), key=lambda f: f['bounds']['y'])
        self.assertEqual(len(frames), 3)
        for above, below in zip(frames, frames[1:]):
            self.assertGreaterEqual(below['bounds']['y'] - above['bounds']['y'] - above['bounds']['height'], 8)

    def test_enclosure_title_uses_space_above_short_left_box(self):
        positions = {'left': {'x': 0, 'y': 41, 'width': 300, 'height': 38},
                     'right': {'x': 372, 'y': 0, 'width': 300, 'height': 120}}
        bounds = io.frame_bounds(['left', 'right'], positions, 'bundle', 'SD/MMC controller · devices')
        self.assertEqual(bounds['y'], -6)
        self.assertGreater(bounds['title_y'], positions['right']['y'])
        self.assertLess(bounds['title_y'], positions['left']['y'])

    def test_content_height_and_domain_enclosure_spacing(self):
        view = io.build_topology(capture([
            pci('0000:00:01.0', 'devices/pci0000:00'),
            pci('0002:20:00.0', 'devices/pci0002:20'),
            pci('0003:30:00.0', 'devices/pci0003:30')]))
        positions = io.diagram_layout(view)
        frames = sorted((f for f in io.diagram_groups(view, positions) if f['kind'] == 'domain'),
                        key=lambda f: f['bounds']['y'])
        self.assertEqual(len(frames), 3)
        for left, right in zip(frames, frames[1:]):
            self.assertLess(left['bounds']['y'] + left['bounds']['height'], right['bounds']['y'])
        node = next(n for n in view['nodes'] if n['kind'] == 'pci')
        empty = dict(node, kind='mmc_area', label=node['name'])
        self.assertEqual(io.device_content(empty), {'rows': [], 'height': 38})
        self.assertGreater(io.device_content(node)['height'], io.device_content(empty)['height'])
        for n in view['nodes']:
            content = io.device_content(n)
            self.assertEqual(positions[n['id']]['height'], content['height'])
            self.assertTrue(all(row['y'] < content['height'] for row in content['rows']))
            children = [c for c in view['nodes'] if c['parent'] == n['id']]
            if children:
                p, q = positions[n['id']], positions[children[0]['id']]
                self.assertEqual(p['y'] + p['height']/2, q['y'] + q['height']/2)

    def test_shared_title_id_filter(self):
        for title in ('nvme0n1', 'mmcblk0', 'eth0', '0000:01:00.0'):
            with self.subTest(title=title):
                self.assertEqual(io.omit_title_id(title, title), '')
                self.assertEqual(io.omit_title_id(title + ' · details', title), 'details')
                self.assertEqual(io.omit_title_id(title + '0 details', title), title + '0 details')

    def test_escaping_and_capture_privilege_are_preserved(self):
        data = capture(root=True)
        data["target"] = '<img src=x onerror="evil()">&'
        view = io.build_topology(data)
        document = io.render_html(view)
        self.assertNotIn('<img src=x', document)
        self.assertIn('&lt;img', document)
        self.assertNotIn(io.ROOTLESS_WARNING, document)
        self.assertIn(data["target"], " ".join(VisibleText(document).parts))

    def test_single_stroke_per_edge_and_device_maxima(self):
        parent = pci("0000:00:01.1", "devices/pci0000:00", current_link_speed="8 GT/s PCIe", current_link_width="4", max_link_speed="16 GT/s PCIe", max_link_width="8")
        child = pci(current_link_speed="8 GT/s PCIe", current_link_width="4", max_link_speed="8 GT/s PCIe", max_link_width="4")
        view = io.build_topology(capture([parent, child], services=["0000:00:01.1:pcie001"]))
        document = io.render_html(view)
        svg = ET.fromstring(document[document.index('<svg id="diagram"'):document.index('</svg>') + 6])
        strokes = [e for e in svg.iter() if e.get('class') == 'link-stroke']
        nodes = {n['id']: n for n in view['nodes']}
        self.assertEqual(len(strokes), len(view['edges']))
        positions = io.diagram_layout(view)
        for edge in view['edges']:
            geometry = io.edge_geometry(positions[edge['parent']], positions[edge['child']])
            rendered = next(e for e in svg.iter() if e.get('class') == 'edge' and e.get('data-child') == edge['child'])
            self.assertEqual([e.get('d') for e in rendered if e.get('class') == 'link-stroke'], geometry['paths'])
            self.assertEqual(geometry['start'][0], positions[edge['parent']]['x'] + io.CARD_WIDTH)
            self.assertEqual(geometry['end'][0], positions[edge['child']]['x'])
        self.assertIn('stroke-dasharray="2 4"', document)
        self.assertNotIn('id="show-speed"', document)
        self.assertIn('>Max: 16 GT/s', document)
        self.assertNotIn('L max:', document)
        self.assertNotIn('R max:', document)
        self.assertIn("16 GT/s ×8 (128 Gb/s)", document)
        self.assertIn("8 GT/s ×4 (32 Gb/s)", document)
        self.assertNotIn('aria-expanded="false"', document)
        self.assertIn(io.ROOTLESS_WARNING, document)

    def test_distinct_devices_and_enclosing_groups(self):
        view = io.build_topology(capture([pci()]))
        node = view['nodes'][-1]
        self.assertEqual(io.device_type(node)[:2], ('Unknown device', 'rectangle'))
        self.assertEqual(io.device_type({'kind': 'usb'})[:2], ('USB', 'hexagon'))
        node['iommu_group'] = io.fact(7)
        positions = io.diagram_layout(view)
        frames = io.diagram_groups(view, positions)
        self.assertTrue(any(f['kind'] == 'domain' for f in frames))
        self.assertTrue(any(f['kind'] == 'iommu' for f in frames))
        for frame in frames:
            b = frame['bounds']
            for ident in frame['members']:
                p = positions[ident]
                self.assertLess(b['x'], p['x'])
                self.assertLess(b['y'], p['y'])
                self.assertGreater(b['x'] + b['width'], p['x'] + p['width'])
                self.assertGreater(b['y'] + b['height'], p['y'] + p['height'])
        document = io.render_html(view)
        self.assertIn('data-group-kind="iommu"><rect', document)


class HotplugTests(unittest.TestCase):
    def test_arbitrary_usb_expansion_preserves_controller_expectations(self):
        for bus in (7, 41):
            endpoint = pci()
            endpoint['links']['iommu_group'] = io.fact('kernel/iommu_groups/9')
            rootpath = endpoint['path'] + '/usb' + str(bus)
            root = record('usb', f'usb{bus}', rootpath, idVendor='1d6b', idProduct='0003')
            hubpath = rootpath + f'/{bus}-7'
            hub = record('usb', f'{bus}-7', hubpath, idVendor='abcd', idProduct='1234')
            diskpath = hubpath + f'/{bus}-7.3'
            usb = record('usb', f'{bus}-7.3', diskpath, idVendor='9876', idProduct='5432')
            lunpath = diskpath + '/host77/target77:0:0/77:0:0:0'
            lun = record('scsi_device', '77:0:0:0', lunpath, model='Unpredictable disk')
            block = record('block', 'sdz', lunpath + '/block/sdz', size='4096')
            net = record('net', 'unpredictable0', hubpath + '/net/unpredictable0', type='1', speed='1000')
            baseline = io.build_topology(capture([endpoint, root]))
            expanded = io.build_topology(capture([endpoint, root, hub, usb, lun, block, net]))
            for view in (baseline, expanded):
                usb_root = next(n for n in view['nodes'] if n['name'] == root['name'])
                owner = next(n for n in view['nodes'] if n['kind'] == 'pci')
                self.assertEqual(usb_root['parent'], owner['id'])
            for node in expanded['nodes']:
                if node['kind'] in ('usb', 'scsi_device', 'network_interface'):
                    self.assertEqual(io.value(node['iommu_group']), 9)
            self.assertTrue(any(n['block_devices'] == ['sdz'] for n in expanded['nodes']))

