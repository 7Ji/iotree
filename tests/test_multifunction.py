"""One displayed upstream link per multifunction PCI device."""
import unittest
import xml.etree.ElementTree as ET

import iotree as io
from tests.test_core import capture, pci


class MultifunctionTests(unittest.TestCase):
    def test_pci_siblings_sort_by_hexadecimal_address(self):
        parent = pci('0000:01:00.0')
        names = ['0000:02:' + slot + '.0' for slot in ('0d', '0c', '04', '05', '06', '08')]
        children = [pci(name, parent['path']) for name in names]
        view = io.build_topology(capture([parent] + children))
        siblings = [n for n in view['nodes'] if n['name'] in names]
        expected = ['0000:02:' + slot + '.0' for slot in ('04', '05', '06', '08', '0c', '0d')]
        self.assertEqual([n['name'] for n in siblings], expected)
        positions = io.diagram_layout(view)
        self.assertEqual([n['name'] for n in sorted(siblings, key=lambda n: positions[n['id']]['y'])], expected)

    def test_shared_link_keeps_functions_and_only_one_rate_label(self):
        for functions in ((0, 1, 3), (1, 3)):
            with self.subTest(functions=functions):
                parent = pci('0000:00:01.1', 'devices/pci0000:00',
                             current_link_speed='8 GT/s', current_link_width='4')
                children = [pci('0000:01:00.' + str(f), parent['path'],
                                current_link_speed='8 GT/s', current_link_width='4') for f in functions]
                view = io.build_topology(capture(list(reversed(children)) + [parent], services=[parent['name'] + ':pcie004']))
                nodes = {n['id']: n for n in view['nodes']}
                edges = [e for e in view['edges'] if nodes[e['child']]['name'] in [r['name'] for r in children]]
                self.assertEqual(len(edges), len(functions))
                representative = next(n for n in view['nodes'] if n['name'] == children[0]['name'])
                self.assertEqual(sum(e['kind'] == 'physical' for e in edges), 1)
                self.assertEqual(len({e['shared_link'] for e in edges}), 1)
                for edge in edges:
                    self.assertEqual(edge['shared_link_representative'], representative['id'])
                    self.assertEqual(nodes[edge['parent']]['name'], parent['name'])
                    if edge['child'] != representative['id']:
                        self.assertEqual(edge['kind'], 'logical')
                        self.assertEqual(edge['current_rate']['status'], 'not_applicable')
                    self.assertEqual(io.value(nodes[edge['child']]['current_rate']), 32_000_000_000)
                positions = io.diagram_layout(view)
                self.assertEqual(len({positions[e['child']]['x'] for e in edges}), 1)
                self.assertEqual(len({io.edge_gap(e, nodes) for e in edges}), 1)
                document = io.render_html(view)
                svg = ET.fromstring(document[document.index('<svg'):document.index('</svg>') + 6])
                groups = {g.get('data-child'): g for g in svg.iter() if g.get('class') == 'edge'}
                for edge in edges:
                    group = groups[edge['child']]
                    path = next(e for e in group if e.get('class') == 'link-stroke')
                    text = next(e for e in group if e.get('class') == 'edge-label')
                    if edge['child'] == representative['id']:
                        self.assertIsNone(path.get('stroke-dasharray'))
                        self.assertIn('8 GT/s', ''.join(text.itertext()))
                    else:
                        self.assertEqual(path.get('stroke-dasharray'), '2 4')
                        self.assertEqual(''.join(text.itertext()).strip(), '')

    def test_other_slots_parents_and_root_attachments_stay_independent(self):
        root = 'devices/pci0000:00'
        parents = [pci('0000:00:01.' + str(f), root) for f in (1, 2)]
        children = [pci('0000:01:00.0', parents[0]['path']),
                    pci('0000:01:01.1', parents[0]['path']),
                    pci('0000:02:00.1', parents[1]['path'])]
        view = io.build_topology(capture(parents + children, services=[p['name'] + ':pcie004' for p in parents]))
        self.assertFalse(any('shared_link' in e for e in view['edges']))
        nodes = {n['id']: n for n in view['nodes']}
        for edge in view['edges']:
            if nodes[edge['child']]['name'] in [p['name'] for p in parents]:
                self.assertEqual(edge['kind'], 'logical')
            elif nodes[edge['child']]['name'] in [c['name'] for c in children]:
                self.assertEqual(edge['kind'], 'physical')
