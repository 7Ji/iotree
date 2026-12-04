"""Optional namespace and system-bus endpoint selection."""
import errno
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import iotree as io
from tests.test_peers import link_replies, name_reply, veth
from tests.test_core import record


class EndpointTests(unittest.TestCase):
    def test_bus_override_environment_and_unset_default(self):
        with patch.dict(io.os.environ, {}, clear=True):
            self.assertEqual(io.system_bus_addresses(), ['/run/dbus/system_bus_socket'])
        with patch.dict(io.os.environ, {'DBUS_SYSTEM_BUS_ADDRESS': ''}):
            self.assertEqual(io.system_bus_addresses(), ['/run/dbus/system_bus_socket'])
        with patch.dict(io.os.environ, {'DBUS_SYSTEM_BUS_ADDRESS': 'tcp:host=remote;unix:path=/custom/bus%20socket,guid=abc;unix:abstract=system%2Cbus'}):
            self.assertEqual(io.system_bus_addresses(), [b'/custom/bus socket', b'\0system,bus'])
            self.assertEqual(io.system_bus_addresses('/explicit/socket'), ['/explicit/socket'])
        for address in ('tcp:host=remote', 'unix:path=relative', 'unix:path=/bus%xx',
                        'unix:path=/bus,path=/other', 'unix:path=/bus,abstract=bus',
                        'unix:abstract=', 'unix:path=/bus%00name'):
            with self.subTest(address=address), patch.dict(io.os.environ, {'DBUS_SYSTEM_BUS_ADDRESS': address}):
                with self.assertRaises(ValueError):
                    io.system_bus_addresses()

    def test_bus_alternatives_preserve_connection_failure(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.connect.side_effect = [FileNotFoundError(errno.ENOENT, 'missing'),
                                          PermissionError(errno.EACCES, 'denied')]
        records = [record('bluetooth_controller', 'hci0', 'devices/controller/bluetooth/hci0')]
        errors = []
        with patch.dict(io.os.environ, {'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/missing;unix:abstract=bus'}), \
                patch.object(io.socket, 'socket', return_value=connection):
            io.collect_bluetooth(records, errors)
        self.assertEqual([call[0][0] for call in connection.connect.call_args_list], [b'/missing', b'\0bus'])
        connection.sendall.assert_not_called()
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]['status'], 'permission_denied')

    def test_namespace_override_reaches_name_lookup_and_missing_is_optional(self):
        errors = []
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(io.namespace_names(errors, str(Path(directory) / 'missing')), {})
            self.assertEqual(errors, [])
            with patch.object(io, 'namespace_names', return_value={'blue': name_reply(0)}) as names, \
                    patch.object(io, 'route_links', return_value=[]):
                records = [veth()]
                links = link_replies(records, namespace=0)
                dumps, replies = io.collect_veth_peers(links, errors, directory)
            io.interpret_links(records, {'link_dump': links, 'peer_dumps': dumps, 'namespace_replies': replies})
            names.assert_called_once_with(errors, directory)
            self.assertEqual(io.value(records[0]['attributes']['peer_namespace']), 'blue (nsid 0)')
