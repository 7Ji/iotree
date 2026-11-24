"""DRM connectors share a card handle through their read-only queries."""
import errno
import unittest
from unittest.mock import patch

import iotree as io
from tests.test_core import record


def connector(name, ident, dev='226:0'):
    return record('display_output', name, 'devices/platform/display/drm/' + name,
                  connector_id=str(ident), card_dev=dev)


class DisplayCollectionTests(unittest.TestCase):
    def test_connectors_open_and_close_each_card_once(self):
        records = [connector('card0-HDMI-A-1', 10), connector('card1-DP-1', 20, '226:1'),
                   connector('card0-Composite-1', 11)]
        queried = []

        def display(queries, card, ident, dev, fd=None):
            self.assertEqual(fd, 10 if card == 'card0' else 11)
            queried.append((card, ident))
            return {'drm_connector': io.fact(str(ident))}

        def open_card(queries, name, dev):
            return 10 if name == 'dri/card0' else 11

        errors = []
        with patch.object(io.DeviceQueries, 'open_device', autospec=True, side_effect=open_card) as opened, \
                patch.object(io.DeviceQueries, 'display', autospec=True, side_effect=display), \
                patch.object(io.os, 'close') as closed:
            io.collect_displays(records, '/selected-dev', errors)
        self.assertEqual(opened.call_count, 2)
        self.assertCountEqual([call[0][0] for call in closed.call_args_list], [10, 11])
        self.assertCountEqual(queried, [('card0', 10), ('card0', 11), ('card1', 20)])
        self.assertEqual([io.value(r['attributes']['drm_connector']) for r in records], ['10', '20', '11'])
        self.assertEqual(errors, [])

    def test_card_open_failure_is_shared_and_preserves_diagnostics(self):
        records = [connector('card0-HDMI-A-1', 10), connector('card0-DP-1', 11)]
        errors = []
        with patch.object(io.DeviceQueries, 'open_device', side_effect=PermissionError(errno.EACCES, 'denied')) as opened, \
                patch.object(io.DeviceQueries, 'display', side_effect=AssertionError('query after failed open')), \
                patch.object(io.os, 'close') as closed:
            io.collect_displays(records, '/selected-dev', errors)
        opened.assert_called_once()
        closed.assert_not_called()
        self.assertEqual(len(errors), 1)
        self.assertTrue(all(r['attributes']['drm_connector']['status'] == 'permission_denied' for r in records))

    def test_shared_handle_closes_when_query_raises(self):
        with patch.object(io.DeviceQueries, 'open_device', return_value=10), \
                patch.object(io.DeviceQueries, 'display', side_effect=ValueError('bad reply')), \
                patch.object(io.os, 'close') as closed:
            with self.assertRaisesRegex(ValueError, 'bad reply'):
                io.collect_displays([connector('card0-DP-1', 10)], '/selected-dev', [])
        closed.assert_called_once_with(10)
