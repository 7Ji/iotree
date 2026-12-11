"""Read-only multimedia queries and interpretation with synthetic kernel data."""
import base64
import ctypes
import errno
import io as streams
import os
import struct
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import iotree as io
from tests.test_core import capture, pci, record


def query(data, source='dev/test/query'):
    name = next(name for name, (_, fields) in io.QUERY_FIELDS.items() if fields.keys() == data.keys())
    size, fields = io.QUERY_FIELDS[name]
    metadata = {'union_offset': 8} if name.startswith('v4l2_format_') else {}
    offset = metadata.get('union_offset', 0)
    body = bytearray(size + offset)
    for key, (position, fmt) in fields.items():
        struct.pack_into('<' + fmt, body, position + offset, data[key])
    return io.fact(base64.b64encode(body).decode(), sources=[source], query=name,
                   encoding='base64', byte_order='little', **metadata)


class MediaTests(unittest.TestCase):
    def setUp(self):
        abi = patch('platform.machine', return_value='x86_64')
        abi.start()
        self.addCleanup(abi.stop)

    def test_ioctl_encodings_follow_architecture_and_reject_unknown_abi(self):
        self.assertEqual(io.ioctl_request('V', 0, 104, True), 0x80685600)
        self.assertEqual(io.ioctl_request('d', 0xa1, 104), 0xc06864a1)
        with patch('platform.machine', return_value='mips64'):
            self.assertEqual(io.ioctl_request('V', 0, 104, True), 0x40685600)
        with patch('platform.machine', return_value='unsupported'):
            self.assertIsNone(io.ioctl_request('V', 0, 104, True))

    def test_drm_current_mode_uses_crtc_clock_not_advertised_modes(self):
        item = record('display_output', 'card0-DP-1', 'devices/gpu/drm/card0/card0-DP-1', status='connected', modes='3840x2160')
        item['attributes'].update(drm_connector=query({'encoder_id': 2}),
                                  drm_encoder=query({'crtc_id': 3}),
                                  drm_crtc=query({'mode_valid': 1, 'width': 1920, 'height': 1080,
                                      'clock': 148500, 'htotal': 2200, 'vtotal': 1125,
                                      'flags': 0, 'vscan': 0}))
        mode = io.display_mode(item)
        self.assertEqual(mode['value'], '1920×1080 @ 60 Hz')
        item['attributes']['drm_crtc'] = io.unavailable('permission_denied', ['dev/dri/card0/DRM_IOCTL_MODE_GETCRTC'])
        self.assertEqual(io.display_mode(item)['status'], 'permission_denied')
        item['attributes']['enabled'] = io.fact('disabled')
        self.assertEqual(io.display_mode(item)['status'], 'inactive')

    def test_drm_refresh_flags_and_unbound_encoder(self):
        item = record('display_output', 'card0-DP-1', 'devices/gpu/output')
        item['attributes'].update(drm_connector=query({'encoder_id': 2}), drm_encoder=query({'crtc_id': 3}))
        for flags, scan, expected in [(0, 0, '60'), (16, 0, '120'), (32, 0, '30'), (0, 2, '30')]:
            item['attributes']['drm_crtc'] = query({'mode_valid': 1, 'width': 640, 'height': 480,
                'clock': 25200, 'htotal': 800, 'vtotal': 525, 'flags': flags, 'vscan': scan})
            self.assertTrue(io.display_mode(item)['value'].endswith('@ ' + expected + ' Hz'))
        item['attributes']['drm_connector'] = query({'encoder_id': 0})
        self.assertEqual(io.display_mode(item)['status'], 'inactive')

    def test_video_caps_use_device_caps_and_configured_interval(self):
        item = record('video_io', 'video0', 'devices/usb/video0')
        item['attributes'].update(v4l2_capability=query({'capabilities': 0x80000003, 'device_caps': 1}),
            v4l2_format_capture=query({'width': 1280, 'height': 720, 'pixelformat': 0}),
            v4l2_parameters_capture=query({'numerator': 1, 'denominator': 30}))
        info = io.video_state(item)
        self.assertEqual(info['direction']['value'], 'Input (capture)')
        self.assertEqual(info['formats'][0]['value'], '1280×720 @ 30 Hz')
        item['attributes']['v4l2_parameters_capture'] = io.unavailable()
        self.assertEqual(io.video_state(item)['formats'][0]['value'], '1280×720 @ Unknown Hz')
        for bits, label in [(0x800000, 'Input (metadata)'), (0x4000, 'Input/output (memory-to-memory)'), (2, 'Output')]:
            item['attributes']['v4l2_capability'] = query({'capabilities': bits, 'device_caps': 0})
            self.assertIn(label, io.video_state(item)['direction']['value'])
        item['attributes']['v4l2_capability'] = io.unavailable('permission_denied')
        self.assertEqual(io.video_state(item)['direction']['status'], 'permission_denied')

    def test_drm_query_is_bounded_and_never_force_probes(self):
        queries = io.DeviceQueries([], '/selected-dev')
        calls = []
        def ioctl(fd, request, buffer, mutate):
            calls.append(request & 255)
            if request & 255 == 0xa7:
                capacity = 1 if len(calls) == 1 else 2
                self.assertEqual(struct.unpack_from('=I', buffer, 32)[0], capacity)
                pointer = struct.unpack_from('=Q', buffer, 8)[0]
                self.assertNotEqual(pointer, 0)
                if capacity == 2:
                    modes = bytes(range(136))
                    ctypes.memmove(pointer, modes, len(modes))
                struct.pack_into('=I', buffer, 32, 2)
                struct.pack_into('=I', buffer, 44, 7)
            elif request & 255 == 0xa6:
                struct.pack_into('=I', buffer, 8, 8)
            elif request & 255 == 0xa1:
                struct.pack_into('=I', buffer, 32, 0)
            else:
                self.fail('Unexpected ioctl')
        with patch.object(queries, 'open_device', return_value=10), patch('os.close'), patch('fcntl.ioctl', side_effect=ioctl):
            attrs = queries.display('card0', 12, io.fact('226:0'))
        self.assertEqual(calls, [0xa7, 0xa7, 0xa6, 0xa1])
        self.assertEqual(io.query_data(attrs['drm_connector']), {'encoder_id': 7})
        self.assertEqual(base64.b64decode(attrs['drm_connector']['mode_buffer']), bytes(range(136)))

    def test_connected_display_renders_model_mode_link_and_advertised_modes(self):
        owner = pci()
        path = owner['path'] + '/drm/card0/'
        connected = record('display_output', 'card0-DP-1', path + 'card0-DP-1',
                           status='connected', enabled='enabled', dpms='On')
        disconnected = record('display_output', 'card0-DP-2', path + 'card0-DP-2',
                              status='disconnected', enabled='disabled')
        unbound = record('display_output', 'card0-DP-3', path + 'card0-DP-3',
                         status='disconnected', enabled='disabled')
        edid = bytearray(128)
        edid[:8] = bytes.fromhex('00 ff ff ff ff ff ff 00')
        edid[21:23] = bytes([60, 33])
        edid[54:72] = bytes.fromhex('00 00 00 fc 00') + b'Panel Test\n  '
        edid[127] = -sum(edid) % 256
        connector = query({'encoder_id': 2})
        raw = bytearray(base64.b64decode(connector['value']))
        struct.pack_into('<I', raw, 32, 2)
        connector['value'] = base64.b64encode(raw).decode()
        modes = bytearray(2 * io.DRM_MODE_SIZE)
        for start, (width, height, htotal, vtotal, clock) in enumerate(
                [(3840, 2160, 4400, 2250, 237600), (1920, 1080, 2200, 1125, 594000)]):
            fields = dict(width=width, height=height, htotal=htotal, vtotal=vtotal,
                          clock=clock, flags=0, vscan=0)
            for key, (position, fmt) in io.DRM_MODE_FIELDS.items():
                struct.pack_into('<' + fmt, modes, start * io.DRM_MODE_SIZE + position, fields[key])
        connector['mode_buffer'] = base64.b64encode(modes).decode()
        connected['attributes'].update(
            edid=io.fact(base64.b64encode(edid).decode(), encoding='base64'),
            drm_connector=connector, drm_encoder=query({'crtc_id': 3}),
            drm_crtc=query(dict(mode_valid=1, width=1920, height=1080, htotal=2200,
                                vtotal=1125, clock=148500, flags=0, vscan=0)))
        disconnected['attributes'].update(
            {key: connected['attributes'][key] for key in ('drm_connector', 'drm_encoder', 'drm_crtc')})
        output = streams.StringIO()
        records = [owner, connected, disconnected, unbound]
        with patch.object(io, 'collect', return_value=capture(records, root=True)), redirect_stdout(output):
            self.assertEqual(io.main([]), 0)
        document = output.getvalue()
        self.assertEqual(document.count('data-kind="display_sink"'), 2)
        self.assertEqual(document.count('>1920×1080 @ 60 Hz</tspan>'), 2)
        self.assertIn('>Panel Test · 27″</text>', document)
        self.assertIn('>• 3840×2160 @ 24 Hz</text>', document)
        self.assertIn('>• 1920×1080 @ 240 Hz</text>', document)
        self.assertNotIn('>Current: 1920×1080 @ 60 Hz</text>', document)
        self.assertRegex(document, r'text-decoration="line-through">unconnected</text>\s*</g>')
        self.assertIn('>Display Power Management Signaling: On</text>', document)
        self.assertIn('>DP-2</text>', document)
        self.assertNotIn('text-decoration="line-through">DP-2</text>', document)
        self.assertNotIn('text-decoration="line-through">DP-1</text>', document)
        self.assertNotIn('>Enabled:', document)
        self.assertNotIn('>Status:', document)

    def test_displayid_product_labels_use_the_extension_version(self):
        owner = pci()
        outputs = []
        for index, (revision, product) in enumerate(((0x13, 5), (0x20, 5), (0x21, 8)), 1):
            name = 'card0-DP-' + str(index)
            output = record('display_output', name, owner['path'] + '/drm/card0/' + name, status='connected')
            edid = bytearray(256)
            edid[:8] = bytes.fromhex('00 ff ff ff ff ff ff 00')
            edid[126] = 1
            edid[127] = -sum(edid[:127]) % 256
            tag = 0x7f if revision < 0x20 else 0x7e
            edid[128:139] = bytes([0x70, revision, 6, product, 0, tag, 0, 3, 0, 0, 0])
            edid[139] = -sum(edid[129:139]) % 256
            edid[255] = -sum(edid[128:255]) % 256
            output['attributes']['edid'] = io.fact(base64.b64encode(edid).decode(), encoding='base64')
            outputs.append(output)
        rendered = streams.StringIO()
        with patch.object(io, 'collect', return_value=capture([owner, *outputs], root=True)), redirect_stdout(rendered):
            self.assertEqual(io.main([]), 0)
        for label in ('Repeater / Translator', 'Desktop Gaming Display', 'Head-mounted AR Display'):
            self.assertIn('>' + label + '</text>', rendered.getvalue())

    def test_video_queries_only_getters_and_correct_stream_types(self):
        queries = io.DeviceQueries([], '/selected-dev')
        calls = []
        def ioctl(fd, request, buffer, mutate):
            calls.append(request & 255)
            if request & 255 == 0:
                struct.pack_into('=II', buffer, 84, 0x80000003, 1)
            else:
                self.assertEqual(struct.unpack_from('=I', buffer)[0], 1)
        with patch.object(queries, 'open_device', return_value=10), patch('os.close'), patch('fcntl.ioctl', side_effect=ioctl):
            attrs = queries.video('video0', io.fact('81:0'))
        self.assertEqual(calls, [0, 4, 21])
        self.assertIn('v4l2_format_capture', attrs)
        self.assertNotIn('v4l2_format_output', attrs)

    def test_query_failure_classification_and_open_flags(self):
        errors = []
        queries = io.DeviceQueries(errors, '/selected-dev')
        with patch('fcntl.ioctl', side_effect=OSError(errno.ENOTTY, 'unsupported')):
            self.assertEqual(queries.query(10, 'dev/test', 'TEST', 0, bytearray(4), 'test')['status'], 'not_exposed')
        self.assertEqual(errors, [])
        with patch('os.open', side_effect=PermissionError(errno.EACCES, 'denied')) as opened:
            with self.assertRaises(PermissionError):
                queries.open_device('video0', io.fact('81:0'))
        self.assertEqual(opened.call_args[0][1] & os.O_ACCMODE, os.O_RDONLY)
        self.assertTrue(opened.call_args[0][1] & os.O_NONBLOCK)
        self.assertTrue(opened.call_args[0][1] & os.O_CLOEXEC)
        from types import SimpleNamespace
        with patch('os.open', return_value=10), patch('os.close') as close, patch('os.fstat',
                return_value=SimpleNamespace(st_mode=0, st_rdev=os.makedev(81, 0))):
            with self.assertRaises(OSError):
                queries.open_device('video0', io.fact('81:0'))
            close.assert_called_once_with(10)

    def test_audio_direction_is_derived_from_pcm_children(self):
        endpoint = pci()
        card = record('audio_card', 'card0', endpoint['path'] + '/sound/card0', id='TestAudio')
        endpoints = [record('audio_pcm', 'pcmC0D0' + suffix, card['path'] + '/pcmC0D0' + suffix)
                     for suffix in ('p', 'c')]
        view = io.build_topology(capture([endpoint, card, *endpoints]))
        card_node = next(n for n in view['nodes'] if n['kind'] == 'audio_card')
        self.assertEqual(card_node['io_direction']['value'], 'Input/output')
        document = io.render_html(view)
        self.assertIn('Audio input/output', document)
        self.assertNotIn('Direction:', document)
        frames = io.diagram_groups(view, io.diagram_layout(view))
        self.assertIn('Audio card · inputs/outputs', [f['label'] for f in frames])

    def test_known_direction_is_in_titles_and_enclosures_without_repeated_rows(self):
        endpoint = pci(**{'class': '0x040300'})
        card = record('audio_card', 'card0', endpoint['path'] + '/sound/card0', id='Audio')
        playback = record('audio_pcm', 'pcmC0D0p', card['path'] + '/pcmC0D0p')
        view = io.build_topology(capture([endpoint, card, playback]))
        card_node = next(n for n in view['nodes'] if n['kind'] == 'audio_card')
        self.assertEqual(io.device_type(card_node)[0], 'Audio output')
        frames = io.diagram_groups(view, io.diagram_layout(view))
        self.assertIn('Audio controller · outputs', [f['label'] for f in frames])
        self.assertIn('Audio card · outputs', [f['label'] for f in frames])
        self.assertNotIn('Direction:', io.render_html(view))
        for label, expected in [('Input (capture)', 'Video input'), ('Output', 'Video output'),
                                ('Input (metadata)', 'Video metadata input'),
                                ('Input/output (memory-to-memory)', 'Video processing')]:
            node = {'kind': 'video_io', 'io_direction': io.fact(label)}
            self.assertEqual(io.device_type(node)[0], expected)

    def test_m2m_does_not_query_per_client_formats(self):
        queries = io.DeviceQueries([], '/selected-dev')
        def ioctl(fd, request, buffer, mutate):
            self.assertEqual(request & 255, 0)
            struct.pack_into('=II', buffer, 84, 0x4000, 0)
        with patch.object(queries, 'open_device', return_value=10), patch('os.close'), patch('fcntl.ioctl', side_effect=ioctl):
            attrs = queries.video('video0', io.fact('81:0'))
        self.assertEqual(set(attrs), {'v4l2_capability'})
        item = record('video_io', 'video0', 'devices/video0')
        item['attributes'].update(attrs)
        self.assertEqual(io.video_state(item)['formats'][0]['status'], 'not_applicable')

    def test_multiplanar_format_and_output_direction(self):
        queries = io.DeviceQueries([], '/selected-dev')
        calls = []
        def ioctl(fd, request, buffer, mutate):
            calls.append(request & 255)
            if request & 255 == 0:
                struct.pack_into('=II', buffer, 84, 0x2000, 0)
            else:
                self.assertEqual(struct.unpack_from('=I', buffer)[0], 10)
                if request & 255 == 4:
                    offset = len(buffer) - 200
                    struct.pack_into('=III', buffer, offset, 640, 480, 0)
                else:
                    struct.pack_into('=II', buffer, 12, 1001, 30000)
        with patch.object(queries, 'open_device', return_value=10), patch('os.close'), patch('fcntl.ioctl', side_effect=ioctl):
            attrs = queries.video('video0', io.fact('81:0'))
        item = record('video_io', 'video0', 'devices/video0')
        item['attributes'].update(attrs)
        state = io.video_state(item)
        self.assertEqual(state['direction']['value'], 'Output')
        self.assertEqual(state['formats'][0]['value'], '640×480 @ 29.97 Hz')

    def test_explicit_sysfs_never_opens_live_media_devices(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'devices').mkdir()
            (root / 'class/video4linux/video0').mkdir(parents=True)
            (root / 'class/video4linux/video0/dev').write_text('81:0')
            with patch.object(io.DeviceQueries, 'open_device', side_effect=AssertionError('live device queried')):
                io.collect(directory)

    def test_query_validation_rejects_invalid_scalar_fields(self):
        endpoint = pci()
        video = record('video_io', 'video0', endpoint['path'] + '/video4linux/video0')
        for raw in ['{}', '[]', '{"capabilities": true, "device_caps": 0}', '{"capabilities": -1, "device_caps": 0}']:
            video['attributes']['v4l2_capability'] = io.fact(raw)
            with self.assertRaises(ValueError):
                io.validate_capture(capture([endpoint, video]))
