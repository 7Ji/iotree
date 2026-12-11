#!/usr/bin/env python3
"""Read Linux kernel observations and render an offline I/O tree. See DESIGN.md."""

import argparse
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
import datetime
import ctypes
import fcntl
import errno
import html
import json
import logging
import math
import os
from pathlib import Path
import platform
import pwd
import re
import socket
import shutil
import subprocess
import sys
import stat
import struct
import textwrap
import time
from urllib.parse import unquote_to_bytes


LOGGER = logging.getLogger("iotree")
ROOTLESS_WARNING = (
    "Running without root. Additional hardware information may be available when run as root."
)
STATUS_TEXT = {
    "permission_denied": "Unavailable due to permission",
    "not_exposed": "Not exposed by kernel",
    "unknown": "Unknown",
    "inactive": "Inactive",
    "not_applicable": "N/A",
    "read_error": "Unavailable due to read error",
    "device_gone": "Device disappeared during collection",
}
PORT_TYPES = {
    0: "endpoint", 1: "legacy_endpoint", 4: "root_port", 5: "upstream_port",
    6: "downstream_port", 7: "pcie_to_pci_bridge", 8: "pci_to_pcie_bridge",
    9: "rc_integrated_endpoint", 10: "rc_event_collector",
}
PCIE_SPEEDS = {1: 2.5, 2: 5, 3: 8, 4: 16, 5: 32, 6: 64, 7: 128}
PCI_ADDRESS = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
INDEXES = {
    "bluetooth_controller": ("class/bluetooth", "uevent Address Name Alias Powered"),
    "bluetooth_device": ("", "Address Name Alias Adapter Connected ServicesResolved UUIDs"),
    "bluetooth_audio": ("", "Device UUID Codec Configuration State Delay Volume"),
    "display_output": ("class/drm", "status enabled dpms modes connector_id edid"),
    "video_io": ("class/video4linux", "name index dev"),
    "audio_card": ("class/sound", "id number"),
    "audio_pcm": ("class/sound", "dev pcm_class"),
    "input_event": ("class/input", "name phys uniq id/bustype id/vendor id/product id/version capabilities/ev capabilities/key capabilities/rel capabilities/abs"),
    "net": ("class/net", "type speed duplex carrier operstate address ifindex iflink uevent"),
    "pci": ("bus/pci/devices", "class vendor device subsystem_vendor subsystem_device current_link_speed current_link_width max_link_speed max_link_width"),
    "usb": ("bus/usb/devices", "idVendor idProduct manufacturer product serial speed version rx_lanes tx_lanes busnum devnum devpath maxchild"),
    "usb_udc": ("class/udc", "is_otg"),
    "usb_role": ("class/usb_role", "role"),
    "usb_gadget": ("bus/gadget/devices", ""),
    "ata_port": ("class/ata_port", "port_no"),
    "ata_link": ("class/ata_link", "sata_spd hw_sata_spd_limit sata_spd_limit"),
    "ata_device": ("class/ata_device", "id class"),
    "scsi_host": ("class/scsi_host", "proc_name state"),
    "scsi_device": ("class/scsi_device", "vendor model type state"),
    "nvme": ("class/nvme", "model serial firmware_rev transport state subsysnqn"),
    "nvme_subsystem": ("class/nvme-subsystem", "subsysnqn"),
    "mmc_host": ("class/mmc_host", ""),
    "mmc_card": ("bus/mmc/devices", "name type"),
    "mmc_rpmb": ("bus/mmc_rpmb/devices", "dev"),
    "mtd": ("class/mtd", "name type size erasesize writesize offset"),
    "ubi_device": ("class/ubi", "dev mtd_num eraseblock_size total_eraseblocks avail_eraseblocks "
                               "bad_peb_count reserved_for_bad ro_mode"),
    "ubi_volume": ("class/ubi", "dev name type reserved_ebs usable_eb_size data_bytes corrupted upd_marker"),
    "block": ("class/block", "size ro"),
    "sas_phy": ("class/sas_phy", "negotiated_linkrate maximum_linkrate_hw maximum_linkrate"),
    "sas_port": ("class/sas_port", "num_phys"),
    "sas_expander": ("class/sas_expander", "sas_address vendor_id product_id product_rev"),
}

NETWORK_SYSFS_EXTRA = {'bond_mode': 'bonding/mode', 'bridge_vlan_filtering': 'bridge/vlan_filtering'}
NETWORK_SYSFS_FIELDS = set(INDEXES['net'][1].split()) | NETWORK_SYSFS_EXTRA.keys() | {'tun_flags'}


def fact(value=None, status="known", sources=(), **extra):
    result = {"status": status, "sources": list(sources), **extra}
    if status == "known":
        result["value"] = value
    return result


def unavailable(status="not_exposed", sources=(), **extra):
    return fact(status=status, sources=sources, **extra)


def value(item, default=None):
    if item.get('status') != 'known':
        return default
    raw = item.get('value', default)
    if item.get('encoding') == 'utf-8':
        return raw.strip()
    if item.get('encoding') == 'base64' and item.get('operation') == 'read_text':
        return base64.b64decode(raw).decode('utf-8', errors='replace').strip()
    return raw


def remove_prefix(text, prefix):
    return text[len(prefix):] if text.startswith(prefix) else text


def remove_suffix(text, suffix):
    return text[:-len(suffix)] if suffix and text.endswith(suffix) else text


def natural(text):
    return tuple((0, int(s)) if s.isdigit() else (1, s.lower())
                 for s in re.split(r"(\d+)", text))


def error_fact(exc, path):
    status = {errno.EACCES: "permission_denied", errno.EPERM: "permission_denied",
              errno.ENOENT: "not_exposed", errno.ENODEV: "device_gone",
              errno.ENXIO: "device_gone"}.get(exc.errno, "read_error")
    return unavailable(status, [path], errno=exc.errno, error=str(exc))


class Sysfs:
    """Bounded, cached reads, with absolute /sys links rebased for synthetic trees."""

    def __init__(self, root):
        self.root = Path(root).absolute()
        self.reads = {}
        self.resolutions = {}
        self.errors = []

    def resolve(self, relative):
        pending = str(relative).split("/")
        done = []
        for count in range(len(pending), 0, -1):
            prefix = '/'.join(pending[:count])
            if prefix in self.resolutions:
                done = self.resolutions[prefix].split('/') if self.resolutions[prefix] else []
                pending = pending[count:]
                break
        links = 0
        while pending:
            part = pending.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if not done:
                    raise OSError(errno.EPERM, "sysfs link escapes selected root", relative)
                done.pop()
                continue
            candidate = self.root.joinpath(*done, part)
            try:
                target = os.readlink(candidate)
            except OSError as exc:
                if exc.errno != errno.EINVAL:
                    raise
                done.append(part)
                continue
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, "too many sysfs links", relative)
            if target.startswith("/"):
                for prefix in (str(self.root) + "/", "/sys/"):
                    if target.startswith(prefix):
                        target = target[len(prefix):]
                        break
                else:
                    raise OSError(errno.EPERM, "sysfs link escapes selected root", relative)
                done = []
            pending = target.split("/") + pending
        result = "/".join(done)
        self.resolutions[str(relative)] = result
        return result

    def resolved(self, relative):
        try:
            return fact(self.resolve(relative), sources=[relative])
        except OSError as exc:
            result = error_fact(exc, relative)
            if result["status"] not in ("not_exposed",):
                self.errors.append(result)
            return result

    def read(self, relative, binary=False):
        key = (relative, binary)
        if key in self.reads:
            return self.reads[key]
        try:
            target = self.root / self.resolve(relative)
            with target.open("rb") as stream:
                reported = os.fstat(stream.fileno()).st_size
                data = stream.read(4096 if binary else 65536)
            metadata = dict(sources=[relative], bytes_read=len(data), reported_size=reported)
            if binary:
                result = fact(base64.b64encode(data).decode('ascii'), encoding='base64', **metadata)
            else:
                try:
                    result = fact(data.decode('utf-8'), encoding='utf-8', **metadata)
                except UnicodeDecodeError:
                    result = fact(base64.b64encode(data).decode('ascii'), encoding='base64',
                                  operation='read_text', **metadata)
        except OSError as exc:
            result = error_fact(exc, relative)
            if result["status"] not in ("not_exposed",):
                self.errors.append(result)
        self.reads[key] = result
        return result

    def entries(self, relative):
        try:
            return sorted(os.listdir(self.root / self.resolve(relative)), key=natural)
        except OSError as exc:
            result = error_fact(exc, relative)
            result["operation"] = "enumerate"
            if result["status"] != "not_exposed":
                self.errors.append(result)
            return []



def signature_types(signature):
    """Split a D-Bus signature without losing container boundaries."""
    def end_at(start, depth=0):
        if start >= len(signature) or depth > 32:
            raise ValueError('Invalid D-Bus signature')
        char = signature[start]
        if char == 'a':
            return end_at(start + 1, depth + 1)
        if char in '({':
            end, close = start + 1, ')' if char == '(' else '}'
            while end < len(signature) and signature[end] != close:
                end = end_at(end, depth + 1)
            if end >= len(signature):
                raise ValueError('Unclosed D-Bus signature')
            return end + 1
        if char not in 'ybnqiuxtdsoghv':
            raise ValueError('Unsupported D-Bus type')
        return start + 1
    if len(signature) > 255:
        raise ValueError('Oversized D-Bus signature')
    result, offset = [], 0
    while offset < len(signature):
        end = end_at(offset)
        result.append(signature[offset:end])
        offset = end
    return result


DBUS_ALIGNMENTS = {'y': 1, 'b': 4, 'n': 2, 'q': 2, 'i': 4, 'u': 4,
                   'x': 8, 't': 8, 'd': 8, 's': 4, 'o': 4, 'g': 1,
                   'h': 4, 'v': 1, 'a': 4, '(': 8, '{': 8}


class DBusReader:
    """Bounded decoder for the local bus's scalar/container reply types."""

    def __init__(self, data, endian):
        self.data, self.endian, self.offset = data, endian, 0

    def take(self, length):
        end = self.offset + length
        if end > len(self.data):
            raise ValueError('Truncated D-Bus message')
        data = self.data[self.offset:end]
        self.offset = end
        return data

    def align(self, width):
        self.take((-self.offset) % width)

    def read(self, signature, depth=0):
        if depth > 32 or len(signature_types(signature)) != 1:
            raise ValueError('Invalid D-Bus value signature')
        char = signature[0]
        self.align(DBUS_ALIGNMENTS[char])
        formats = {'y': 'B', 'b': 'I', 'n': 'h', 'q': 'H', 'i': 'i', 'u': 'I',
                   'x': 'q', 't': 'Q', 'd': 'd', 'h': 'I'}
        if char in formats:
            fmt = self.endian + formats[char]
            result = struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]
            if char == 'b':
                if result not in (0, 1):
                    raise ValueError('Invalid D-Bus boolean')
                return bool(result)
            return result
        if char in 'sog':
            length = self.read('y' if char == 'g' else 'u', depth + 1)
            result = self.take(length).decode('utf-8')
            if self.take(1) != b'\0':
                raise ValueError('Invalid D-Bus string terminator')
            return result
        if char == 'v':
            return self.read(self.read('g', depth + 1), depth + 1)
        if char in '({':
            return tuple(self.read(t, depth + 1) for t in signature_types(signature[1:-1]))
        if char == 'a':
            length = self.read('u', depth + 1)
            item = signature[1:]
            self.align(DBUS_ALIGNMENTS[item[0]])
            end = self.offset + length
            if end > len(self.data):
                raise ValueError('Truncated D-Bus array')
            result = []
            while self.offset < end:
                result.append(self.read(item, depth + 1))
            if self.offset != end:
                raise ValueError('Invalid D-Bus array length')
            return dict(result) if item.startswith('{') else result
        raise ValueError('Unsupported D-Bus value')


def system_bus_addresses(path=None):
    if path is not None:
        return [path]
    address = os.environ.get('DBUS_SYSTEM_BUS_ADDRESS')
    if not address:
        return ['/run/dbus/system_bus_socket']
    sockets = []
    for alternative in address.split(';'):
        transport, separator, parameters = alternative.partition(':')
        if transport != 'unix' or not separator:
            continue
        fields = {}
        for parameter in parameters.split(','):
            key, separator, encoded = parameter.partition('=')
            if not separator or key in fields or re.search(r'%(?![0-9a-fA-F]{2})', encoded):
                raise ValueError('Invalid system bus address')
            fields[key] = unquote_to_bytes(encoded)
        if ('path' in fields) == ('abstract' in fields):
            raise ValueError('System bus address needs one Unix path or abstract name')
        key = 'path' if 'path' in fields else 'abstract'
        name = fields[key]
        if not name or b'\0' in name or (key == 'path' and not name.startswith(b'/')):
            raise ValueError('Invalid system bus socket name')
        sockets.append(name if key == 'path' else b'\0' + name)
    if not sockets:
        raise ValueError('System bus address has no supported Unix transport')
    return sockets


def bluez_objects(system_bus=None):
    """Read BlueZ's existing objects. No activation, subscriptions or device calls."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        deadline = time.monotonic() + 3
        connection.settimeout(3)
        addresses = system_bus_addresses(system_bus)
        for index, address in enumerate(addresses):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout('System bus query timed out')
            connection.settimeout(remaining)
            try:
                connection.connect(address)
                break
            except OSError:
                if index == len(addresses) - 1:
                    raise

        def receive(length):
            result = bytearray()
            while len(result) < length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout('System bus query timed out')
                connection.settimeout(remaining)
                chunk = connection.recv(length - len(result))
                if not chunk:
                    raise OSError(errno.EIO, 'System bus closed the connection')
                result.extend(chunk)
            return bytes(result)

        identity = str(os.geteuid()).encode().hex().encode()
        connection.sendall(b'\0AUTH EXTERNAL ' + identity + b'\r\n')
        response = bytearray()
        while not response.endswith(b'\r\n') and len(response) < 4096:
            response.extend(receive(1))
        if not response.startswith(b'OK '):
            raise PermissionError(errno.EACCES, 'System bus authentication rejected')
        connection.sendall(b'BEGIN\r\n')

        def call(serial, destination, path, interface, member):
            header = bytearray()
            for code, sig, text in ((1, 'o', path), (2, 's', interface), (3, 's', member), (6, 's', destination)):
                header.extend(b'\0' * ((-len(header)) % 8))
                header.extend(bytes([code, 1]) + sig.encode() + b'\0')
                raw = text.encode()
                header.extend(struct.pack('<I', len(raw)) + raw + b'\0')
            message = struct.pack('<BBBBIII', ord('l'), 1, 2, 1, 0, serial, len(header))
            connection.sendall(message + header + b'\0' * ((-len(header)) % 8))
            for _ in range(256):
                fixed = receive(16)
                if fixed[0] not in (ord('l'), ord('B')) or fixed[3] != 1:
                    raise ValueError('Invalid system bus message')
                endian = '<' if fixed[0] == ord('l') else '>'
                body_length, _, header_length = struct.unpack(endian + 'III', fixed[4:])
                padded = (header_length + 7) & ~7
                if padded + body_length > 16 * 1024 * 1024:
                    raise ValueError('Oversized system bus message')
                fields = DBusReader(receive(padded), endian)
                headers = {}
                while fields.offset < header_length:
                    code, data = fields.read('(yv)')
                    headers[code] = data
                body = DBusReader(receive(body_length), endian)
                if headers.get(5) != serial:
                    continue
                if fixed[1] == 3:
                    error_name = headers.get(4, '')
                    error_number = (errno.ENOENT if error_name in (
                        'org.freedesktop.DBus.Error.ServiceUnknown', 'org.freedesktop.DBus.Error.NameHasNoOwner',
                        'org.freedesktop.DBus.Error.UnknownMethod') else errno.EACCES if error_name in (
                        'org.freedesktop.DBus.Error.AccessDenied', 'org.freedesktop.DBus.Error.AuthFailed') else errno.EIO)
                    raise OSError(error_number, error_name)
                if fixed[1] != 2:
                    raise ValueError('Unexpected system bus reply')
                signature = headers.get(8, '')
                values = [body.read(t) for t in signature_types(signature)]
                if body.offset != body_length:
                    raise ValueError('Trailing system bus reply data')
                return signature, values
            raise OSError(errno.EIO, 'No matching system bus reply')

        call(1, 'org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'Hello')
        signature, result = call(2, 'org.bluez', '/', 'org.freedesktop.DBus.ObjectManager', 'GetManagedObjects')
        if signature != 'a{oa{sa{sv}}}':
            raise ValueError('Invalid BlueZ ObjectManager reply')
        return result[0]


def query_failure(exc, source):
    if isinstance(exc, OSError):
        if exc.errno in (errno.EINVAL, errno.ENOTTY, errno.EOPNOTSUPP, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
            return unavailable('not_exposed', [source], error=str(exc))
        return error_fact(exc, source)
    return unavailable('read_error', [source], error=str(exc))


BLUEZ_PROPERTIES = {
    'bluetooth_controller': {'Address': str, 'Name': str, 'Alias': str, 'Powered': bool},
    'bluetooth_device': {'Address': str, 'Name': str, 'Alias': str, 'Adapter': str,
                         'Connected': bool, 'ServicesResolved': bool, 'UUIDs': list},
    'bluetooth_audio': {'Device': str, 'UUID': str, 'Codec': int, 'Configuration': list,
                        'State': str, 'Delay': int, 'Volume': int},
}


def collect_bluetooth(records, errors, system_bus=None):
    source = 'dbus/org.bluez/GetManagedObjects'
    try:
        objects = bluez_objects(system_bus)
        controllers = {r['name']: r for r in records if r['kind'] == 'bluetooth_controller'}
        transports = [(p, interfaces['org.bluez.MediaTransport1']) for p, interfaces in objects.items()
                      if 'org.bluez.MediaTransport1' in interfaces]
        needed = {p.get('Device') for _, p in transports}
        remote_ids = {value(attribute(r, 'uniq'), '').lower() for r in records
                      if r['kind'] == 'input_event' and value(attribute(r, 'id/bustype'), '').lower() == '0005'}
        additions = []
        for path, interfaces in objects.items():
            if 'org.bluez.Adapter1' in interfaces and path.rsplit('/', 1)[-1] in controllers:
                kind, properties = 'bluetooth_controller', interfaces['org.bluez.Adapter1']
                record = copy.deepcopy(controllers[path.rsplit('/', 1)[-1]])
            elif 'org.bluez.Device1' in interfaces:
                kind, properties = 'bluetooth_device', interfaces['org.bluez.Device1']
                if (properties.get('Connected') is not True and path not in needed
                        and properties.get('Address', '').lower() not in remote_ids):
                    continue
                record = None
            elif 'org.bluez.MediaTransport1' in interfaces:
                kind, properties = 'bluetooth_audio', interfaces['org.bluez.MediaTransport1']
                record = None
            else:
                continue
            if record is None:
                record = {'kind': kind, 'name': path.rsplit('/', 1)[-1],
                          'path': 'dbus/org.bluez' + path, 'attributes': {}, 'links': {}}
            interface = {'bluetooth_controller': 'Adapter1', 'bluetooth_device': 'Device1',
                         'bluetooth_audio': 'MediaTransport1'}[kind]
            for key, expected in BLUEZ_PROPERTIES[kind].items():
                prop_source = 'dbus/org.bluez' + path + '/org.bluez.' + interface + '/' + key
                if key not in properties:
                    record['attributes'][key] = unavailable(sources=[prop_source])
                    continue
                item = properties[key]
                if type(item) is not expected:
                    raise ValueError('Invalid BlueZ property type: ' + key)
                record['attributes'][key] = fact(item, sources=[prop_source])
            validate_radio_record(record)
            additions.append(record)
        for record in additions:
            if record['kind'] == 'bluetooth_controller':
                controllers[record['name']]['attributes'] = record['attributes']
            else:
                records.append(record)
    except (OSError, ValueError, TypeError, KeyError, struct.error) as exc:
        result = query_failure(exc, source)
        for record in records:
            if record['kind'] == 'bluetooth_controller':
                for key in BLUEZ_PROPERTIES['bluetooth_controller']:
                    if attribute(record, key)['status'] != 'known':
                        record['attributes'][key] = copy.deepcopy(result)
        if result['status'] != 'not_exposed':
            errors.append(result)


def netlink_attribute_items(data, order='='):
    result = []
    for kind, start, end in netlink_attribute_offsets(data, 0, len(data), order):
        result.append((kind, data[start:end]))
    return result


def netlink_attribute_offsets(data, offset, end, order):
    while offset < end:
        if end - offset < 4:
            raise ValueError('Truncated netlink attribute header')
        length, kind = struct.unpack_from(order + 'HH', data, offset)
        if length < 4 or offset + length > end:
            raise ValueError('Invalid netlink attribute length')
        yield kind & 0x3fff, offset + 4, offset + length
        offset += (length + 3) & ~3


def netlink_attributes(data, order='='):
    return dict(netlink_attribute_items(data, order))


def wireless_bands(packets, wiphy, order='='):
    """Retain only the selected radio's per-interface-type HE capability bytes."""
    entries = {}
    for packet in packets:
        if wiphy is None or packet.get(1) != wiphy:
            continue
        for band, raw in netlink_attribute_items(packet.get(22, b''), order):
            for attr, payload in netlink_attribute_items(raw, order):
                if attr != 9:  # NL80211_BAND_ATTR_IFTYPE_DATA
                    continue
                for _, data in netlink_attribute_items(payload, order):
                    attrs = netlink_attributes(data, order)
                    iftypes = sorted(netlink_attributes(attrs.get(1, b''), order))
                    entry = entries.setdefault((band, tuple(iftypes)), {'band': band, 'iftypes': iftypes})
                    for key, index in (('he_phy', 3), ('he_mcs', 4)):
                        if index in attrs:
                            raw_bytes = list(attrs[index])
                            if key in entry and entry[key] != raw_bytes:
                                raise ValueError('Inconsistent split WLAN capabilities')
                            entry[key] = raw_bytes
                    if any(index in attrs for index in (8, 9, 10, 12, 13)):
                        entry['later_phy'] = True
    bands = [entries[key] for key in sorted(entries)]
    for band in bands:
        phy, mcs = band.get('he_phy'), band.get('he_mcs')
        if (phy is not None and len(phy) != 11
                or mcs is not None and len(mcs) not in (4, 8, 12)):
            raise ValueError('Invalid WLAN HE capability length')
        if phy is not None and mcs is not None:
            required = 4 + 4 * (bool(phy[0] & 8) + bool(phy[0] & 16))
            if len(mcs) < required:
                raise ValueError('WLAN HE MCS maps disagree with channel widths')
    return bands


def wireless_bitrate(attrs, order='='):
    if 5 in attrs:
        return struct.unpack(order + 'I', attrs[5])[0] * 100000
    if 1 in attrs:
        return struct.unpack(order + 'H', attrs[1])[0] * 100000
    return None


def wireless_query(ifindex, source):
    """Query one existing interface and its station table; never request a scan."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as connection:
        deadline = time.monotonic() + 2
        connection.settimeout(2)
        connection.bind((0, 0))
        serial = 0

        def request(family, command, kind, payload, dump=False, extra=b''):
            nonlocal serial
            serial += 1
            attr = struct.pack('=HH', len(payload) + 4, kind) + payload
            attr += b'\0' * ((-len(attr)) % 4)
            body = bytes([command, 1, 0, 0]) + attr + extra
            flags = 1 | (0x300 if dump else 0)
            connection.sendto(struct.pack('=IHHII', 16 + len(body), family, flags, serial, 0) + body, (0, 0))
            result = []
            for _ in range(256):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout('nl80211 query timed out')
                connection.settimeout(remaining)
                packet, _, recv_flags, sender = connection.recvmsg(65536)
                if recv_flags & socket.MSG_TRUNC:
                    raise ValueError('Truncated nl80211 reply')
                if sender[0] != 0:
                    continue
                offset = 0
                while offset < len(packet):
                    if len(packet) - offset < 16:
                        raise ValueError('Truncated netlink header')
                    length, msg_type, msg_flags, seq, _ = struct.unpack_from('=IHHII', packet, offset)
                    if length < 16 or offset + length > len(packet):
                        raise ValueError('Invalid netlink message length')
                    content = packet[offset + 16:offset + length]
                    offset += (length + 3) & ~3
                    if seq != serial:
                        continue
                    if msg_type == 2:
                        error = struct.unpack_from('=i', content)[0]
                        if error:
                            raise OSError(-error, os.strerror(-error))
                        return result
                    if msg_flags & 0x10:
                        raise OSError(errno.EAGAIN, 'Interrupted nl80211 dump')
                    if msg_type == 3:
                        if len(content) >= 4:
                            error = struct.unpack_from('=i', content)[0]
                            if error:
                                raise OSError(abs(error), os.strerror(abs(error)))
                        return result
                    if msg_type != family or len(content) < 4:
                        raise ValueError('Unexpected nl80211 reply')
                    result.append(content)
                    if not dump:
                        return result
            raise ValueError('Too many nl80211 reply messages')

        families = request(16, 3, 2, b'nl80211\0')
        family = struct.unpack('=H', netlink_attributes(families[0][4:])[1])[0]
        result = {'family': message_fact([base64.b64encode(body).decode('ascii') for body in families],
                                         source + '/family')}

        def observe(key, command, **options):
            query_source = source + '/' + key
            try:
                bodies = request(family, command, 3, struct.pack('=I', ifindex), **options)
                result[key] = message_fact([base64.b64encode(body).decode('ascii') for body in bodies],
                                           query_source)
                return bodies
            except (OSError, ValueError, struct.error) as exc:
                result[key] = query_failure(exc, query_source)
                return []

        interfaces = observe('interface', 5)
        if not interfaces:
            return result
        interface = netlink_attributes(interfaces[0][4:])
        if 3 not in interface or struct.unpack('=I', interface[3])[0] != ifindex:
            return result
        observe('wiphy', 1, dump=True, extra=struct.pack('=HH', 4, 174))  # SPLIT_WIPHY_DUMP
        if interface.get(5) == struct.pack('=I', 2):
            observe('stations', 17, dump=True)
        return result


def interpret_wireless(record, replies):
    scopes = {
        'interface': ('wlan_iftype', 'wlan_frequency', 'wlan_ssid'),
        'wiphy': ('wlan_bands',),
        'stations': ('wlan_peer', 'wlan_tx_bitrate', 'wlan_rx_bitrate'),
    }
    interface = {}
    attrs = record['attributes']
    for scope, fields in scopes.items():
        item = replies.get(scope, replies.get('failure', unavailable()))
        for key in fields:
            attrs[key] = (copy.deepcopy(item) if item['status'] != 'known'
                          else unavailable(sources=item['sources']))
        if item['status'] != 'known':
            continue
        try:
            packets = [(netlink_attributes(body[4:], order), order) for body, order in message_bodies(item)]
            data = {}
            if scope == 'interface' and packets:
                candidate, order = packets[0]
                if str(struct.unpack(order + 'I', candidate[3])[0]) != value(attribute(record, 'ifindex')):
                    raise ValueError('nl80211 interface identity mismatch')
                interface = candidate
                for key, ident in (('wlan_iftype', 5), ('wlan_frequency', 38)):
                    if ident in interface and len(interface[ident]) == 4:
                        data[key] = str(struct.unpack(order + 'I', interface[ident])[0])
                if 52 in interface and len(interface[52]) <= 32:
                    data['wlan_ssid'] = base64.b64encode(interface[52]).decode('ascii')
            elif scope == 'wiphy' and interface:
                order = packets[0][1] if packets else '='
                data['wlan_bands'] = wireless_bands([packet for packet, _ in packets], interface.get(1), order)
            elif scope == 'stations' and len(packets) == 1:
                station, order = packets[0]
                if 6 in station and len(station[6]) == 6:
                    data['wlan_peer'] = ':'.join(format(byte, '02x') for byte in station[6])
                info = netlink_attributes(station.get(21, b''), order)
                for key, ident in (('wlan_tx_bitrate', 8), ('wlan_rx_bitrate', 14)):
                    if ident in info:
                        bitrate = wireless_bitrate(netlink_attributes(info[ident], order), order)
                        if bitrate is not None:
                            data[key] = str(bitrate)
            for key, raw in data.items():
                attrs[key] = fact(raw, sources=item['sources'])
        except (ValueError, KeyError, struct.error) as exc:
            for key in fields:
                attrs[key] = unavailable('read_error', item['sources'], error=str(exc))


def is_wlan(record):
    return ('DEVTYPE=wlan' in value(attribute(record, 'uevent'), '').splitlines()
            or any(value(record.get('links', {}).get(key, {})) is not None for key in ('phy80211', 'wireless')))


MAC_ADDRESS = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')
BLUETOOTH_UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')


def validate_radio_record(record):
    """Validate the saved scalar query observations before topology interpretation."""
    attrs = record['attributes']
    for key, item in attrs.items():
        if item.get('status') != 'known':
            continue
        text = item.get('value')
        if record['kind'] in BLUEZ_PROPERTIES and key in BLUEZ_PROPERTIES[record['kind']]:
            expected = BLUEZ_PROPERTIES[record['kind']][key]
            if type(text) is not expected:
                raise ValueError('Invalid Bluetooth property type')
            if key in ('Adapter', 'Device') and not re.fullmatch(r'/org/bluez/hci\d+(?:/[A-Za-z0-9_]+)*', text):
                raise ValueError('Invalid Bluetooth object reference')
            if key == 'Address' and not MAC_ADDRESS.fullmatch(text):
                raise ValueError('Invalid Bluetooth address')
            if key == 'UUID' and not BLUETOOTH_UUID.fullmatch(text):
                raise ValueError('Invalid Bluetooth UUID')
            if key == 'State' and text not in ('idle', 'pending', 'active', 'broadcasting'):
                raise ValueError('Invalid Bluetooth transport state')
            if expected is int and (not 0 <= text <= {'Codec': 255, 'Volume': 127, 'Delay': 65535}[key]):
                raise ValueError('Invalid Bluetooth numeric property')
            if expected is list:
                data = text
                if len(data) > 65536:
                    raise ValueError('Invalid Bluetooth list')
                if key == 'UUIDs' and any(not isinstance(v, str) or not BLUETOOTH_UUID.fullmatch(v) for v in data):
                    raise ValueError('Invalid Bluetooth service UUIDs')
                if key == 'Configuration' and any(type(v) is not int or not 0 <= v <= 255 for v in data):
                    raise ValueError('Invalid Bluetooth configuration')


def wireless_maximum(record):
    item = attribute(record, 'wlan_bands')
    if item['status'] != 'known':
        return {side: copy.deepcopy(item) for side in ('tx', 'rx')}
    iftype = attribute(record, 'wlan_iftype')
    if iftype['status'] != 'known':
        return {side: copy.deepcopy(iftype) for side in ('tx', 'rx')}
    sources = list(dict.fromkeys(item['sources'] + iftype['sources']))
    result = {side: unavailable(sources=sources) for side in ('tx', 'rx')}
    for band in item['value']:
        if int(iftype['value']) not in band['iftypes'] or not all(k in band for k in ('he_phy', 'he_mcs')):
            continue
        phy, raw = band['he_phy'], bytes(band['he_mcs'])
        width = 40 if band['band'] == 0 and phy[0] & 2 else 80 if band['band'] in (1, 3) and phy[0] & 4 else 20
        widths, offset = [(width, 0)], 4
        for flag in (8, 16):
            if phy[0] & flag:
                if band['band'] in (1, 3):
                    widths.append((160, offset))
                offset += 4
        gi = 0.8 if phy[1] & 64 or phy[7] & 4 else 1.6
        for side, map_offset in (('rx', 0), ('tx', 2)):
            if result[side]['status'] == 'not_exposed':
                result[side] = unavailable('unknown', sources)
            for width, offset in widths:
                mcs_map = struct.unpack_from('<H', raw, offset + map_offset)[0]
                for nss in range(1, 9):
                    code = (mcs_map >> ((nss - 1) * 2)) & 3
                    if code == 3:
                        continue
                    efficiency = (5, 20 / 3, 25 / 3)[code]
                    subcarriers = {20: 234, 40: 468, 80: 980, 160: 1960}[width]
                    rate = int(round(subcarriers * efficiency * nss / (12.8 + gi) * 10)) * 100000
                    if rate > value(result[side], 0):
                        result[side] = fact(rate, sources=sources, family='HE', band=band['band'],
                                            width_mhz=width, nss=nss, mcs=(7, 9, 11)[code], gi_us=gi,
                                            basis='Nominal HE capability; not negotiated throughput')
    return result


def directional_color_rate(rates):
    known = [r for r in rates.values() if r['status'] == 'known']
    if known:
        best = max(known, key=lambda r: r['value'])
        return fact(best['value'], sources=best['sources'], basis='Greater known directional rate for color')
    for status in ('inactive', 'permission_denied', 'read_error', 'device_gone', 'unknown', 'not_exposed'):
        for item in rates.values():
            if item['status'] == status:
                return copy.deepcopy(item)
    return unavailable()


# Field offsets in the Linux UAPI output buffers.
VIDEO_FORMAT_FIELDS = {'width': (0, 'I'), 'height': (4, 'I'), 'pixelformat': (8, 'I')}
VIDEO_PARAMETER_FIELDS = {'numerator': (12, 'I'), 'denominator': (16, 'I')}
DRM_MODE_SIZE = 68
DRM_MODE_LIMIT = 4096
DRM_MODE_FIELDS = {'clock': (0, 'I'), 'width': (4, 'H'), 'htotal': (10, 'H'),
                   'height': (14, 'H'), 'vtotal': (20, 'H'), 'vscan': (22, 'H'),
                   'flags': (28, 'I')}
QUERY_FIELDS = {
    'drm_connector': (80, {'encoder_id': (44, 'I')}),
    'drm_encoder': (20, {'crtc_id': (8, 'I')}),
    'drm_crtc': (104, {'mode_valid': (32, 'I'), **{
        field: (36 + offset, fmt) for field, (offset, fmt) in DRM_MODE_FIELDS.items()}}),
    'v4l2_capability': (104, {'capabilities': (84, 'I'), 'device_caps': (88, 'I')}),
    'v4l2_format_capture': (200, VIDEO_FORMAT_FIELDS),
    'v4l2_format_output': (200, VIDEO_FORMAT_FIELDS),
    'v4l2_parameters_capture': (204, VIDEO_PARAMETER_FIELDS),
    'v4l2_parameters_output': (204, VIDEO_PARAMETER_FIELDS),
}


def query_data(item):
    if item['status'] != 'known':
        return {}
    query = item.get('query')
    if query not in QUERY_FIELDS or item.get('encoding') != 'base64':
        raise ValueError('Invalid device query encoding')
    order = item.get('byte_order')
    if order not in ('little', 'big'):
        raise ValueError('Invalid device query byte order')
    size, fields = QUERY_FIELDS[query]
    offset = 0
    if query.startswith('v4l2_format_'):
        offset = item.get('union_offset')
        if offset not in (4, 8):
            raise ValueError('Invalid V4L2 format alignment')
    raw = base64.b64decode(item['value'], validate=True)
    if len(raw) != size + offset or query == 'drm_connector' and any(raw[:32]):
        raise ValueError('Invalid device query buffer')
    if query == 'drm_connector':
        modes = base64.b64decode(item.get('mode_buffer', ''), validate=True)
        if len(modes) % DRM_MODE_SIZE or len(modes) > DRM_MODE_LIMIT * DRM_MODE_SIZE:
            raise ValueError('Invalid DRM mode buffer')
    order = '<' if order == 'little' else '>'
    return {field: struct.unpack_from(order + fmt, raw, offset + position)[0]
            for field, (position, fmt) in fields.items()}


def ioctl_request(letter, number, size, read_only=False):
    machine = platform.machine().lower()
    if machine.startswith(('mips', 'ppc', 'powerpc')):
        direction, shift = (2 if read_only else 6), 29
    elif machine.startswith(('x86', 'i386', 'i486', 'i586', 'i686', 'amd64', 'arm', 'aarch64', 'riscv', 'loongarch', 's390')):
        direction, shift = (2 if read_only else 3), 30
    else:
        return None
    return (direction << shift) | (size << 16) | (ord(letter) << 8) | number


class DeviceQueries:
    """A whitelist of non-streaming, read-only DRM/V4L2 kernel observations."""

    def __init__(self, errors, root):
        self.errors = errors
        self.root = Path(root).resolve()

    def failure(self, exc, source):
        result = error_fact(exc, source)
        result['operation'] = 'ioctl'
        if exc.errno in (errno.ENOTTY, errno.EINVAL, errno.EOPNOTSUPP):
            result['status'] = 'not_exposed'
        if result['status'] != 'not_exposed':
            self.errors.append(result)
        return result

    def open_device(self, name, expected, device_type=stat.S_IFCHR,
                    flags=os.O_RDONLY | os.O_NONBLOCK):
        dev = value(expected, '')
        if not re.fullmatch(r'\d+:\d+', dev):
            raise OSError(errno.ENOENT, 'Device number not exposed')
        path = (self.root / name).resolve()
        try:
            path.relative_to(self.root)
        except ValueError:
            raise OSError(errno.EPERM, 'Device node escapes selected root', name)
        fd = os.open(path, flags | os.O_CLOEXEC)
        try:
            observed = os.fstat(fd)
            number = str(os.major(observed.st_rdev)) + ':' + str(os.minor(observed.st_rdev))
            if stat.S_IFMT(observed.st_mode) != device_type or number != dev:
                raise OSError(errno.ENODEV, 'Device number differs from sysfs')
        except BaseException:
            os.close(fd)
            raise
        return fd

    def query(self, fd, source, name, request, buffer, query, **metadata):
        source += '/' + name
        if request is None:
            return unavailable(sources=[source], error='Device query ABI not exposed')
        try:
            fcntl.ioctl(fd, request, buffer, True)
            if query == 'drm_connector':
                buffer[:32] = bytes(32)  # Four userspace array pointers.
                count = struct.unpack_from('=I', buffer, 32)[0]
                modes = metadata['mode_buffer']
                raw = modes[:count * DRM_MODE_SIZE] if count * DRM_MODE_SIZE <= len(modes) else b''
                metadata['mode_buffer'] = base64.b64encode(raw).decode('ascii')
            return fact(base64.b64encode(buffer).decode('ascii'), sources=[source], operation='ioctl',
                        encoding='base64', byte_order=sys.byteorder, query=query, **metadata)
        except OSError as exc:
            return self.failure(exc, source)

    def display(self, card, connector_id, dev, fd=None):
        source = 'dev/dri/' + card
        attrs = {}
        owns_fd = fd is None
        try:
            if owns_fd:
                fd = self.open_device('dri/' + card, dev)
        except OSError as exc:
            attrs['drm_connector'] = (copy.deepcopy(dev) if dev['status'] != 'known'
                                      else self.failure(exc, source))
            return attrs
        try:
            capacity = 1
            for _ in range(3):
                modes = ctypes.create_string_buffer(capacity * DRM_MODE_SIZE)
                buffer = bytearray(80)
                struct.pack_into('=Q', buffer, 8, ctypes.addressof(modes))
                struct.pack_into('=I', buffer, 32, capacity)  # Zero would force a probe.
                struct.pack_into('=I', buffer, 48, connector_id)
                connector = self.query(fd, source, 'DRM_IOCTL_MODE_GETCONNECTOR',
                    ioctl_request('d', 0xa7, 80), buffer, 'drm_connector', mode_buffer=modes)
                if connector['status'] != 'known':
                    attrs.setdefault('drm_connector', connector)
                    break
                attrs['drm_connector'] = connector
                count = struct.unpack_from('=I', buffer, 32)[0]
                if count <= capacity or count > DRM_MODE_LIMIT:
                    break
                capacity = count
            encoder = query_data(attrs['drm_connector']).get('encoder_id', 0)
            if not encoder:
                return attrs
            buffer = bytearray(20)
            struct.pack_into('=I', buffer, 0, encoder)
            attrs['drm_encoder'] = self.query(fd, source, 'DRM_IOCTL_MODE_GETENCODER',
                ioctl_request('d', 0xa6, 20), buffer, 'drm_encoder')
            crtc = query_data(attrs['drm_encoder']).get('crtc_id', 0)
            if not crtc:
                return attrs
            buffer = bytearray(104)
            struct.pack_into('=I', buffer, 12, crtc)
            attrs['drm_crtc'] = self.query(fd, source, 'DRM_IOCTL_MODE_GETCRTC',
                ioctl_request('d', 0xa1, 104), buffer, 'drm_crtc')
            return attrs
        finally:
            if owns_fd:
                os.close(fd)

    def video(self, name, dev):
        source = 'dev/' + name
        attrs = {}
        try:
            fd = self.open_device(name, dev)
        except OSError as exc:
            attrs['v4l2_capability'] = (copy.deepcopy(dev) if dev['status'] != 'known'
                                       else self.failure(exc, source))
            return attrs
        try:
            attrs['v4l2_capability'] = self.query(fd, source, 'VIDIOC_QUERYCAP',
                ioctl_request('V', 0, 104, True), bytearray(104), 'v4l2_capability')
            caps = effective_video_caps(attrs['v4l2_capability'])
            if caps is None or caps & (0x4000 | 0x8000):
                return attrs
            # Pointer-bearing v4l2_format union has native alignment.
            alignment = ctypes.alignment(ctypes.c_void_p)
            offset = ((4 + alignment - 1) // alignment) * alignment
            size = offset + 200
            for direction, bit, multi_bit, single_type, multi_type in (
                    ('capture', 1, 0x1000, 1, 9), ('output', 2, 0x2000, 2, 10)):
                if not caps & (bit | multi_bit):
                    continue
                stream_type = multi_type if caps & multi_bit else single_type
                buffer = bytearray(size)
                struct.pack_into('=I', buffer, 0, stream_type)
                attrs['v4l2_format_' + direction] = self.query(fd, source, 'VIDIOC_G_FMT/' + direction,
                    ioctl_request('V', 4, size), buffer, 'v4l2_format_' + direction, union_offset=offset)
                buffer = bytearray(204)
                struct.pack_into('=I', buffer, 0, stream_type)
                attrs['v4l2_parameters_' + direction] = self.query(fd, source, 'VIDIOC_G_PARM/' + direction,
                    ioctl_request('V', 21, 204), buffer, 'v4l2_parameters_' + direction)
            return attrs
        finally:
            os.close(fd)


def effective_video_caps(item):
    if item['status'] != 'known':
        return None
    data = query_data(item)
    return data['device_caps'] if data['capabilities'] & 0x80000000 else data['capabilities']


def display_mode(record):
    attrs = record['attributes']
    enabled = attribute(record, 'enabled')
    if value(enabled) == 'disabled' and value(attribute(record, 'status')) != 'disconnected':
        return unavailable('inactive', enabled['sources'])
    for key, field in (('drm_connector', 'encoder_id'), ('drm_encoder', 'crtc_id'), ('drm_crtc', 'mode_valid')):
        item = attrs.get(key, unavailable())
        if item['status'] != 'known':
            return copy.deepcopy(item)
        if not query_data(item)[field]:
            return unavailable('inactive', item['sources'])
    item = attrs['drm_crtc']
    timing = drm_timing(query_data(item))
    if timing is None:
        return unavailable('unknown', item['sources'])
    return fact(format_display_timing(timing), sources=item['sources'])


def drm_timing(mode):
    if not all(mode[k] > 0 for k in ('width', 'height', 'clock', 'htotal', 'vtotal')):
        return None
    hz = mode['clock'] * 1000 / (mode['htotal'] * mode['vtotal'])
    interlaced = bool(mode['flags'] & 16)
    if interlaced:
        hz *= 2
    if mode['flags'] & 32:
        hz /= 2
    if mode['vscan'] > 1:
        hz /= mode['vscan']
    return mode['width'], mode['height'], hz, interlaced


def format_display_timing(timing, show_interlace=False):
    width, height, hz, interlaced = timing
    return '{}×{}{} @ {:g} Hz'.format(width, height, 'i' if show_interlace and interlaced else '', round(hz, 3))


def drm_advertised_timings(item):
    if item['status'] != 'known':
        return []
    order = '<' if item['byte_order'] == 'little' else '>'
    count = struct.unpack_from(order + 'I', base64.b64decode(item['value']), 32)[0]
    modes = base64.b64decode(item.get('mode_buffer', ''), validate=True)
    if count > DRM_MODE_LIMIT or len(modes) != count * DRM_MODE_SIZE:
        return []
    timings = []
    for start in range(0, len(modes), DRM_MODE_SIZE):
        mode = {key: struct.unpack_from(order + fmt, modes, start + offset)[0]
                for key, (offset, fmt) in DRM_MODE_FIELDS.items()}
        timing = drm_timing(mode)
        if timing is not None:
            timings.append(timing)
    return timings


def edid_blocks(raw):
    if len(raw) < 128 or raw[:8] != bytes.fromhex('00 ff ff ff ff ff ff 00') or sum(raw[:128]) % 256:
        return
    yield 0, raw[:128]
    for start in range(128, min(len(raw) - 127, (1 + raw[126]) * 128), 128):
        block = raw[start:start + 128]
        if sum(block) % 256 == 0:
            yield start, block


def displayid_blocks(block):
    end = 5 + block[2]
    if end >= 127 or sum(block[1:end + 1]) % 256:
        return
    start = 5
    while start + 3 <= end:
        size = block[start + 2]
        if start + 3 + size > end:
            break
        yield start, block[start], block[start + 3:start + 3 + size]
        start += 3 + size


def edid_detailed_timing(data):
    clock = int.from_bytes(data[:2], 'little') * 10
    width = data[2] + ((data[4] & 0xf0) << 4)
    height = data[5] + ((data[7] & 0xf0) << 4)
    htotal = width + data[3] + ((data[4] & 15) << 8)
    vtotal = height + data[6] + ((data[7] & 15) << 8)
    # EDID encodes interlaced detailed timings per field.
    if data[17] & 0x80:
        height *= 2
        vtotal = vtotal * 2 + 1
    return drm_timing(dict(width=width, height=height, htotal=htotal, vtotal=vtotal, clock=clock,
                           vscan=0, flags=16 if data[17] & 0x80 else 0))


def edid_text(raw):
    return ''.join(chr(byte) for byte in raw.split(b'\n', 1)[0] if 32 <= byte <= 126).strip()


DISPLAYID_FORMS = {
    1: {
        1: 'Test Structure',
        2: 'Display Panel',
        3: 'Monitor',
        4: 'TV',
        5: 'Repeater / Translator',
        6: 'Direct Drive Monitor',
    },
    2: {
        1: 'Test Structure',
        2: 'Display',
        3: 'TV',
        4: 'Desktop Productivity Display',
        5: 'Desktop Gaming Display',
        6: 'Presentation Display',
        7: 'Head-mounted VR Display',
        8: 'Head-mounted AR Display',
    },
}


def edid_display(raw):
    model, form, timings = '', 'Display', []
    displayid_size = base_timing_size = base_image_size = cta_size = None
    for start, block in edid_blocks(raw):
        descriptors = []
        if start == 0:
            if block[21] and block[22]:
                base_image_size = (block[21] * 10, block[22] * 10)
            descriptors = [block[i:i + 18] for i in range(54, 126, 18)]
            names = (edid_text(data[5:]) for data in descriptors if data[:5] == b'\0\0\0\xfc\0')
            model = next(filter(None, names), '')
        elif block[0] == 0x02 and 4 <= block[2] <= 109:
            descriptors = [block[i:i + 18] for i in range(block[2], 110, 18)]
        elif block[0] == 0x70:
            sections = list(displayid_blocks(block))
            if not sections:
                continue
            form = DISPLAYID_FORMS.get(block[1] >> 4, {}).get(block[3], form)
            for offset, tag, data in sections:
                if tag in (0x00, 0x20) and len(data) >= 12:
                    model = model or edid_text(data[12:12 + data[11]])
                if tag in (0x01, 0x21) and len(data) >= 4 and displayid_size is None:
                    width, height = struct.unpack_from('<HH', data)
                    if width and height:
                        unit = 1 if tag == 0x21 and block[offset + 1] & 0x80 else 0.1
                        displayid_size = (width * unit, height * unit)
                if tag in (0x03, 0x22):
                    for offset in range(0, len(data) - 19, 20):
                        entry = data[offset:offset + 20]
                        width, hblank, _, _, height, vblank = struct.unpack_from('<6H', entry, 4)
                        clock = (int.from_bytes(entry[:3], 'little') + 1) * (10 if tag == 0x03 else 1)
                        timing = drm_timing(dict(width=width + 1, height=height + 1, htotal=width + hblank + 2,
                                                 vtotal=height + vblank + 2, clock=clock,
                                                 vscan=0, flags=16 if entry[3] & 0x10 else 0))
                        if timing is not None:
                            timings.append(timing)
        for data in descriptors:
            timing = edid_detailed_timing(data)
            if timing is None:
                continue
            timings.append(timing)
            width = data[12] | ((data[14] & 0xf0) << 4)
            height = data[13] | ((data[14] & 0x0f) << 8)
            if width and height:
                if start == 0:
                    base_timing_size = base_timing_size or (width, height)
                else:
                    cta_size = cta_size or (width, height)
    return model, form, displayid_size or base_timing_size or base_image_size or cta_size, timings


def display_sink(record):
    edid = attribute(record, 'edid')
    raw = base64.b64decode(value(edid, '')) if edid.get('encoding') == 'base64' else b''
    model, form, size_mm, edid_modes = edid_display(raw)
    connector = attribute(record, 'drm_connector')
    modes = drm_advertised_timings(connector)
    sources = connector['sources'] if modes else edid['sources']
    modes = modes or edid_modes
    if not modes:
        return model, form, size_mm, unavailable('unknown', sources)

    return model, form, size_mm, fact([format_display_timing(mode, True) for mode in modes], sources=sources)


def video_state(record):
    item = attribute(record, 'v4l2_capability')
    caps = effective_video_caps(item)
    if caps is None:
        return {'direction': copy.deepcopy(item), 'formats': [copy.deepcopy(item)]}
    m2m = bool(caps & (0x4000 | 0x8000))
    capture = bool(caps & (1 | 0x1000))
    output = bool(caps & (2 | 0x2000))
    meta_in, meta_out = bool(caps & 0x800000), bool(caps & 0x08000000)
    label = ('Input/output (memory-to-memory)' if m2m else
             'Input/output' if (capture or meta_in) and (output or meta_out) else
             'Input (capture)' if capture else 'Output' if output else
             'Input (metadata)' if meta_in else 'Output (metadata)' if meta_out else None)
    direction = fact(label, sources=item['sources']) if label else unavailable('unknown', item['sources'])
    formats = []
    for name, enabled in (('capture', capture), ('output', output)):
        if not enabled or m2m:
            continue
        fmt = attribute(record, 'v4l2_format_' + name)
        if fmt['status'] != 'known':
            formats.append(copy.deepcopy(fmt))
            continue
        data = query_data(fmt)
        if not data['width'] or not data['height']:
            formats.append(unavailable('unknown', fmt['sources']))
            continue
        interval = attribute(record, 'v4l2_parameters_' + name)
        params = query_data(interval)
        hz = (params['denominator'] / params['numerator']
              if params.get('numerator') and params.get('denominator') else None)
        text = '{}×{} @ {} Hz'.format(data['width'], data['height'], '{:g}'.format(round(hz, 3)) if hz else 'Unknown')
        formats.append(fact(text, sources=list(dict.fromkeys(fmt['sources'] + interval['sources'])), direction=name))
    return {'direction': direction, 'formats': formats or [unavailable('not_applicable', item['sources'])]}

def load_ids(explicit, candidates):
    vendors, devices = {}, {}
    paths = candidates if explicit is None else explicit
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    last_error = None
    for path in paths:
        try:
            stream = open(path, encoding="utf-8", errors="replace")
        except OSError as exc:
            last_error = exc
            continue
        vendor = None
        with stream:
            for line in stream:
                if line.startswith("C "):
                    break
                match = re.match(r"^([0-9a-fA-F]{4})\s+(.+)", line)
                child = re.match(r"^\t([0-9a-fA-F]{4})\s+(.+)", line)
                if match:
                    vendor = match[1].lower()
                    vendors[vendor] = match[2].strip()
                elif child and vendor:
                    devices[vendor + ":" + child[1].lower()] = child[2].strip()
        break
    else:
        if explicit is not None:
            raise ValueError(f'No readable ID database among {paths!r}: {last_error}')
    return vendors, devices


def discover_mount(filesystem_type):
    mounts = Path('/proc/self/mountinfo').read_text(encoding='utf-8')
    for line in mounts.splitlines():
        before, separator, after = line.partition(' - ')
        fields = before.split()
        filesystem = after.split()
        if (separator and len(fields) >= 6 and filesystem
                and filesystem[0] == filesystem_type and fields[3] == '/'):
            return re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4])
    raise ValueError('No complete ' + filesystem_type + ' mount found in /proc/self/mountinfo; use --' + filesystem_type + ' DIR')


def discover_sysfs_mount():
    return discover_mount('sysfs')


def discover_devtmpfs_mount():
    return discover_mount('devtmpfs')


def route_links(namespace=None, bridge_vlans=False):
    request = struct.pack('=B15x', 7 if bridge_vlans else 0)  # AF_BRIDGE or AF_UNSPEC
    if bridge_vlans:
        request += struct.pack('=HHI', 8, 29, 2)  # IFLA_EXT_MASK, RTEXT_FILTER_BRVLAN
    if namespace is not None:
        request += struct.pack('=HHi', 8, 46, namespace)
    result, received = [], 0
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
        sock.settimeout(3)
        sock.bind((0, 0))
        sock.send(struct.pack('=IHHII', 16 + len(request), 18, 0x301, 1, 0) + request)
        while received <= 16 * 1024 * 1024:
            packet = sock.recv(1048576)
            if not packet:
                raise ValueError('Incomplete link dump')
            received += len(packet)
            offset = 0
            while offset + 16 <= len(packet):
                length, kind, flags, seq, pid = struct.unpack_from('=IHHII', packet, offset)
                if length < 16 or offset + length > len(packet):
                    raise ValueError('Invalid route netlink message')
                body = packet[offset + 16:offset + length]
                offset += (length + 3) & ~3
                if flags & 4:
                    raise OSError(errno.EINTR, 'Interrupted link dump')
                if kind in (2, 3):
                    code = struct.unpack_from('=i', body)[0] if body else 0
                    if code:
                        raise OSError(abs(code), os.strerror(abs(code)))
                    if kind == 3:
                        return result
                if kind == 16:
                    result.append(base64.b64encode(body).decode('ascii'))
        raise ValueError('Oversized link dump')


def link_data(item):
    result = {}
    for body, order in message_bodies(item):
        if len(body) < 16:
            raise ValueError('Truncated link reply')
        attrs = netlink_attributes(body[16:], order)
        name = attrs.get(3, b'').rstrip(b'\0').decode('utf-8', errors='surrogateescape')
        info = netlink_attributes(attrs.get(18, b''), order)
        net_kind = info.get(1, b'').rstrip(b'\0').decode()
        data = netlink_attributes(info.get(2, b''), order) if net_kind in ('vlan', 'bond', 'bridge', 'tun') else {}
        result[name] = {'net_kind': net_kind}
        if len(body) >= 16 and struct.unpack_from(order + 'i', body, 4)[0] > 0:
            result[name]['ifindex'] = str(struct.unpack_from(order + 'i', body, 4)[0])
        for key, ident, fmt in [('iflink', 5, '=I'), ('peer_netnsid', 37, '=i')]:
            if ident in attrs:
                result[name][key] = str(struct.unpack(order + fmt[1:], attrs[ident])[0])
        if 1 in attrs:
            result[name]['address'] = ':'.join(format(byte, '02x') for byte in attrs[1])
        permanent = attrs.get(54, b'')  # IFLA_PERM_ADDRESS
        if not (len(permanent) == 6 and any(permanent)) and info.get(4) == b'bond\0':
            slave = netlink_attributes(info.get(5, b''), order)
            permanent = slave.get(4, b'')  # IFLA_BOND_SLAVE_PERM_HWADDR
        if len(permanent) == 6 and any(permanent):
            result[name]['permanent_address'] = ':'.join(format(byte, '02x') for byte in permanent)
        if 16 in attrs:
            result[name]['operstate'] = {0: 'unknown', 1: 'notpresent', 2: 'down', 3: 'lowerlayerdown',
                                        4: 'testing', 5: 'dormant', 6: 'up'}.get(attrs[16][0], 'unknown')
        if net_kind == 'veth':
            result[name]['peer_namespace'] = ('nsid ' + result[name]['peer_netnsid']
                if int(result[name].get('peer_netnsid', '-1')) >= 0 else
                'Unknown' if 37 in attrs else 'Current')
        if net_kind == 'tun' and 3 in data:
            result[name]['tun_type'] = str(struct.unpack('=B', data[3])[0])
        fields = {'vlan': (1, 'vlan_id', '=H'), 'bond': (1, 'bond_mode', '=B'),
                  'bridge': (7, 'bridge_vlan_filtering', '=B')}
        if net_kind in fields:
            ident, key, fmt = fields[net_kind]
            if ident in data and len(data[ident]) == struct.calcsize(fmt):
                result[name][key] = str(struct.unpack(order + fmt[1:], data[ident])[0])
    return result


def bridge_vlan_data(item):
    ports = {}
    for body, order in message_bodies(item):
        if len(body) < 16 or body[0] != 7:
            continue
        attrs = netlink_attributes(body[16:], order)
        if len(attrs.get(10, b'')) != 4 or 3 not in attrs:
            continue
        name = attrs[3].rstrip(b'\0').decode('utf-8', errors='surrogateescape')
        index = str(struct.unpack_from(order + 'i', body, 4)[0])
        bridge = str(struct.unpack(order + 'I', attrs[10])[0])
        rows = []
        for kind, data in netlink_attribute_items(attrs.get(26, b''), order):
            if kind != 2 or len(data) != 4:  # IFLA_BRIDGE_VLAN_INFO
                continue
            flags, vid = struct.unpack(order + 'HH', data)
            labels = [label for bit, label in ((2, 'PVID'), (4, 'Egress Untagged')) if flags & bit]
            rows.append(' '.join([str(vid)] + labels))
        ports[name, index] = bridge, rows
    return ports


def namespace_names(errors, root=None):
    """Resolve already assigned namespace IDs through existing named handles."""
    names = {}
    try:
        entries = sorted(Path('/run/netns' if root is None else root).iterdir(), key=lambda path: natural(path.name))
    except FileNotFoundError:
        return names
    except OSError as exc:
        errors.append(query_failure(exc, 'netlink/route/namespace-names'))
        return names
    for entry in entries:
        try:
            with entry.open('rb') as handle, socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
                sock.settimeout(3)
                sock.bind((0, 0))
                body = bytes(4) + struct.pack('=HHI', 8, 3, handle.fileno())
                sock.send(struct.pack('=IHHII', len(body) + 16, 90, 1, 1, 0) + body)
                packet = sock.recv(65536)
                length, kind = struct.unpack_from('=IH', packet)
                if length < 20 or length > len(packet):
                    raise ValueError('Invalid namespace-ID reply')
                if kind == 2:
                    code = struct.unpack_from('=i', packet, 16)[0]
                    raise OSError(abs(code) or errno.EIO, 'Namespace-ID query failed')
                if kind != 88:
                    raise ValueError('Unexpected namespace-ID reply')
                names[entry.name] = message_fact([base64.b64encode(packet[16:length]).decode('ascii')],
                                                 'netlink/route/namespace-names/' + entry.name)
        except (OSError, ValueError, KeyError, struct.error) as exc:
            failure = query_failure(exc, 'netlink/route/namespace-names/' + entry.name)
            names[entry.name] = failure
            errors.append(failure)
    return names


def collect_veth_peers(links, errors, netns=None):
    namespaces = sorted({int(item['peer_netnsid']) for item in link_data(links).values()
                         if item['net_kind'] == 'veth' and item.get('peer_netnsid', '').isdecimal()})

    def query(namespace):
        source = 'netlink/route/peers/nsid-' + str(namespace)
        try:
            return message_fact(route_links(namespace), source)
        except (OSError, ValueError, struct.error) as exc:
            return query_failure(exc, source)

    with ThreadPoolExecutor(max_workers=8) as workers:
        snapshots = dict(zip(map(str, namespaces), workers.map(query, namespaces)))
    errors.extend(item for item in snapshots.values() if item['status'] != 'known')
    return snapshots, namespace_names(errors, netns) if namespaces else {}


def interpret_links(records, facts):
    link_dump = facts.get('link_dump', unavailable())
    network = link_data(link_dump)
    vlan_dump = facts.get('bridge_vlan_dump', unavailable())
    bridge_ports = bridge_vlan_data(vlan_dump)
    snapshots = {int(ident): (link_data(item), item if item['status'] != 'known' else None)
                 for ident, item in facts.get('peer_dumps', {}).items()}
    names = {}
    for name, item in facts.get('namespace_replies', {}).items():
        for body, order in message_bodies(item):
            attrs = netlink_attributes(body[4:], order)
            if 1 in attrs and len(attrs[1]) == 4:
                names.setdefault(struct.unpack(order + 'i', attrs[1])[0], []).append(name)
    interfaces = [record for record in records if record['kind'] == 'net']
    for record in interfaces:
        attrs = record['attributes']
        for key, kind in [('bond_mode', 'bond'), ('bridge_vlan_filtering', 'bridge'), ('tun_flags', 'tun')]:
            item = attribute(record, key)
            if item['status'] == 'known':
                attrs['net_kind'] = fact(kind, sources=item['sources'])
        for key, raw in network.get(record['name'], {}).items():
            attrs[key] = fact(raw, sources=link_dump['sources'])
    filtered_bridges = {value(attribute(record, 'ifindex')) for record in interfaces
                        if value(attribute(record, 'bridge_vlan_filtering')) == '1'}
    for record in interfaces:
        bridge, vlans = bridge_ports.get((record['name'], value(attribute(record, 'ifindex'))), (None, []))
        if bridge is not None and bridge in filtered_bridges and vlans:
            record['attributes']['bridge_vlans'] = fact(vlans, sources=vlan_dump['sources'])
    veths = [r for r in records if r['kind'] == 'net' and value(attribute(r, 'net_kind')) == 'veth']
    current = {value(attribute(r, 'ifindex')): r for r in veths}
    for record in veths:
        attrs = record['attributes']
        peer_index = value(attribute(record, 'iflink'), '')
        namespace = value(attribute(record, 'peer_namespace'), 'Unknown')
        source = 'netlink/route/peers/' + record['name']
        peer, failure = {}, None
        if namespace == 'Current':
            candidate = current.get(peer_index)
            if candidate and value(attribute(candidate, 'iflink')) == value(attribute(record, 'ifindex')):
                peer = {key: value(attribute(candidate, key)) for key in ('operstate', 'address')}
                peer['name'] = candidate['name']
        elif value(attribute(record, 'peer_netnsid'), '').isdecimal():
            ident = int(value(attribute(record, 'peer_netnsid')))
            snapshot, failure = snapshots.get(ident, ({}, None))
            for name, item in snapshot.items():
                if (item.get('ifindex') == peer_index and item.get('net_kind') == 'veth'
                        and item.get('iflink') == value(attribute(record, 'ifindex'))):
                    peer = dict(item, name=name)
                    break
            if ident in names:
                namespace = ', '.join(names[ident]) + ' (nsid ' + str(ident) + ')'
        attrs['peer_namespace'] = fact(namespace, sources=[source]) if namespace != 'Unknown' else unavailable('unknown', [source])
        attrs['peer_ifindex'] = copy.deepcopy(attribute(record, 'iflink'))
        for target, key in [('peer_name', 'name'), ('peer_state', 'operstate'), ('peer_address', 'address')]:
            attrs[target] = (fact(peer[key], sources=[source]) if peer.get(key) is not None else
                             copy.deepcopy(failure) if failure else unavailable('unknown', [source]))


def message_fact(messages, source):
    return fact(messages, sources=[source], encoding='base64', byte_order=sys.byteorder)


def message_bodies(item):
    if item['status'] != 'known':
        return
    if item.get('byte_order') not in ('little', 'big') or item.get('encoding') != 'base64':
        raise ValueError('Invalid netlink reply encoding')
    if not isinstance(item['value'], list):
        raise ValueError('Invalid netlink reply')
    order = '<' if item['byte_order'] == 'little' else '>'
    for encoded in item['value']:
        if not isinstance(encoded, str):
            raise ValueError('Invalid netlink message')
        yield bytearray(base64.b64decode(encoded, validate=True)), order


def lvm_rows(item):
    if item['status'] != 'known':
        return []
    document = json.loads(base64.b64decode(item['value'], validate=True), object_pairs_hook=unique_keys)
    if not isinstance(document, dict) or not isinstance(document.get('report'), list):
        raise ValueError('Invalid LVM report')
    rows = []
    for group in document['report']:
        if not isinstance(group, dict) or not isinstance(group.get('pv', []), list):
            raise ValueError('Invalid LVM report group')
        for row in group.get('pv', []):
            fields = {'pv_name', 'pv_uuid', 'vg_name', 'vg_uuid', 'pv_size'}
            if (not isinstance(row, dict) or not fields <= row.keys()
                    or any(not isinstance(row[key], str) for key in fields | (
                        row.keys() & {'pv_free', 'vg_size', 'vg_free'}))):
                raise ValueError('Invalid LVM report row')
            rows.append(row)
    return rows


def udev_fs_type(udev_root, dev):
    relative = 'data/b' + dev
    source = 'udev/' + relative
    try:
        with (udev_root / relative).open('rb') as database:
            for line in database:
                if line.startswith(b'E:ID_FS_TYPE='):
                    raw = line[len(b'E:ID_FS_TYPE='):].rstrip(b'\n')
                    if raw:
                        return fact(raw.decode('ascii'), sources=[source])
    except (OSError, UnicodeError) as exc:
        return query_failure(exc, source)
    return unavailable(sources=[source])


def blkid_fs_type(blkid, queries, name, expected):
    source = 'blkid/TYPE/' + name
    if not blkid:
        return unavailable(sources=[source])
    try:
        fd = queries.open_device(name, expected, stat.S_IFBLK, os.O_PATH | os.O_NOFOLLOW)
        try:
            # Keep the verified node pinned while blkid opens it for reading.
            result = subprocess.run([blkid, '-p', '-s', 'TYPE', '-o', 'value', '/proc/self/fd/' + str(fd)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3,
                                    pass_fds=(fd,), env=dict(os.environ, LC_ALL='C'))
        finally:
            os.close(fd)
        if result.returncode == 0 and result.stdout:
            return fact(result.stdout.decode('ascii'), sources=[source], encoding='utf-8',
                        bytes_read=len(result.stdout))
        if result.returncode == 8 or (result.returncode in (0, 2) and not result.stderr):
            return unavailable('unknown', [source])
        if b'Permission denied' in result.stderr or b'Operation not permitted' in result.stderr:
            return unavailable('permission_denied', [source])
        return unavailable('read_error', [source], exit_status=result.returncode)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return query_failure(exc, source)


def dm_table(device_root, dev):
    source = 'dmsetup/table/' + dev
    if not shutil.which('dmsetup'):
        return unavailable(sources=[source])
    try:
        control = (device_root / 'mapper/control').resolve(strict=True)
        control.relative_to(device_root)
        if not stat.S_ISCHR(control.stat().st_mode):
            return unavailable(sources=[source])
        major, minor = dev.split(':')
        result = subprocess.run(['dmsetup', 'table', '--major', major, '--minor', minor],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3,
                                env=dict(os.environ, DM_DEV_DIR=str(device_root)))
        if result.returncode:
            if b'Permission denied' in result.stderr or b'Operation not permitted' in result.stderr:
                return unavailable('permission_denied', [source])
            return unavailable('read_error', [source])
        return fact(result.stdout.decode('utf-8', errors='replace'), sources=[source])
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return query_failure(exc, source)


def lvm_report(device_root):
    source = 'lvm/pvs'
    if not shutil.which('pvs'):
        return unavailable(sources=[source])
    try:
        device_root = Path(device_root).resolve()
        quoted = '"' + str(device_root).replace('\\', '\\\\').replace('"', '\\"') + '"'
        config = 'devices { dir = ' + quoted + ' scan = [ ' + quoted + ' ] obtain_device_list_from_udev = 0 }'
        report = subprocess.run(['pvs', '--readonly', '--config', config, '--reportformat', 'json',
                                 '--units', 'b', '--nosuffix', '-o',
                                 'pv_name,pv_uuid,vg_name,vg_uuid,pv_size,pv_free,vg_size,vg_free'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=15,
                                env=dict(os.environ, DM_DEV_DIR=str(device_root)))
        stderr = report.stderr.decode('utf-8', errors='replace')
        if report.returncode or (os.geteuid() != 0 and 'Failure' in stderr):
            raise OSError(errno.EACCES if os.geteuid() else errno.EIO, stderr.strip())
        result = fact(base64.b64encode(report.stdout).decode('ascii'), sources=[source], encoding='base64', devices={})
        try:
            rows = lvm_rows(result)
        except ValueError:
            return result
        for row in rows:
            name = row['pv_name']
            if name in result['devices']:
                continue
            try:
                path = Path(name).resolve()
                path.relative_to(device_root)
                observed = path.stat()
                result['devices'][name] = fact({'st_mode': observed.st_mode, 'st_rdev': observed.st_rdev},
                                               sources=[source], operation='stat')
            except OSError as exc:
                result['devices'][name] = query_failure(exc, source)
            except ValueError as exc:
                result['devices'][name] = unavailable('not_applicable', [source], error=str(exc))
        return result
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        return query_failure(exc, source)


def collect(root=None, pci_ids=None, usb_ids=None, target=None, devtmpfs=None, netns=None, system_bus=None,
            udev=None):
    if target is None:
        try:
            target = validate_target(platform.node())
        except (OSError, ValueError):
            target = 'localhost'
    validate_target(target)
    live_devices = root is None or devtmpfs is not None
    blkid = shutil.which('blkid') if live_devices else None
    udev_root = Path('/run/udev' if udev is None else udev)
    fs = Sysfs(discover_sysfs_mount() if root is None else root)
    os.listdir(fs.root / "devices")  # A missing/unusable root is a fatal input error.
    device_root = None
    if live_devices:
        device_root = Path(discover_devtmpfs_mount() if devtmpfs is None else devtmpfs).resolve()
        os.listdir(device_root)  # Reject an unusable device directory before collection.
    cap_eff = None
    try:
        status = Path("/proc/self/status").read_text()
        match = re.search(r"^CapEff:\s*([0-9a-f]+)$", status, re.M)
        if match:
            cap_eff = match[1]
    except OSError:
        pass
    pci_names = load_ids(pci_ids, ["/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids"])
    usb_names = load_ids(usb_ids, ["/usr/share/hwdata/usb.ids", "/usr/share/misc/usb.ids", "/var/lib/usbutils/usb.ids"])
    records, ancestors = [], {}
    link_dump = unavailable(sources=['netlink/route/links'])
    bridge_vlan_source = 'netlink/route/bridge-vlans'
    bridge_vlan_dump = unavailable(sources=[bridge_vlan_source])
    if live_devices:
        try:
            link_dump = message_fact(route_links(), 'netlink/route/links')
        except (OSError, ValueError, struct.error) as exc:
            link_dump = query_failure(exc, 'netlink/route/links')
            fs.errors.append(link_dump)
        try:
            bridge_vlan_dump = message_fact(route_links(bridge_vlans=True), bridge_vlan_source)
        except (OSError, ValueError, struct.error) as exc:
            bridge_vlan_dump = query_failure(exc, bridge_vlan_source)
            fs.errors.append(bridge_vlan_dump)
    def collect_record(job):
        kind, index, attributes, name = job
        fs = Sysfs(root_path)
        device_queries = DeviceQueries(fs.errors, device_root) if live_devices else None
        patterns = {'display_output': r'card\d+-.+', 'video_io': r'video\d+',
                    'audio_card': r'card\d+', 'audio_pcm': r'pcmC\d+D\d+[pc]',
                    'bluetooth_controller': r'hci\d+',
                    'ubi_device': r'ubi[0-9]+', 'ubi_volume': r'ubi[0-9]+_[0-9]+'}
        if kind in patterns and not re.fullmatch(patterns[kind], name):
            return None, fs.errors
        if kind == "input_event" and not re.fullmatch(r"event\d+", name):
            return None, fs.errors
        if kind == "mtd" and name.endswith("ro"):
            return None, fs.errors
        alias = index + "/" + name
        resolved = fs.resolved(alias)
        if resolved["status"] != "known":
            return None, fs.errors
        path = resolved["value"]
        if kind == 'net':
            try:
                if not stat.S_ISDIR((fs.root / path).stat().st_mode):
                    return None, fs.errors
            except OSError as exc:
                result = error_fact(exc, alias)
                result['operation'] = 'stat'
                if result['status'] != 'not_exposed':
                    fs.errors.append(result)
                return None, fs.errors
        record = {"kind": kind, "name": name, "path": path, "alias": alias,
                  "attributes": {}, "links": {}}
        attr_base = alias + "/device" if kind in ("scsi_device", "input_event") else alias
        if kind == 'net':
            record['attributes']['uevent'] = fs.read(alias + '/uevent')
            for marker in ('phy80211', 'wireless'):
                record['links'][marker] = fs.resolved(alias + '/' + marker)
        block_entries = set(fs.entries(alias)) if kind == 'block' else set()
        if kind == 'block':
            if 'partition' in block_entries:
                attributes += ' partition start'
            if 'nsid' in block_entries:
                attributes += ' nsid uuid nguid eui subsysnqn'
        for attr in attributes.split():
            if (kind == 'net' and attr in ('speed', 'duplex')
                    and (is_wlan(record) or value(attribute(record, 'type')) != '1')):
                record['attributes'][attr] = unavailable('not_applicable', [alias + '/' + attr])
            elif kind == 'bluetooth_controller' and attr != 'uevent':
                record['attributes'][attr] = unavailable()
            else:
                record["attributes"][attr] = fs.read(attr_base + "/" + attr, binary=kind == 'display_output' and attr == 'edid')
        if live_devices and kind == 'net' and is_wlan(record):
            index_value = value(attribute(record, 'ifindex'), '')
            if index_value.isdecimal():
                source = 'netlink/nl80211/' + name
                try:
                    record['wireless_replies'] = wireless_query(int(index_value), source)
                except (OSError, ValueError, struct.error, IndexError, KeyError) as exc:
                    record['wireless_replies'] = {'failure': query_failure(exc, source)}
        if kind in ('net', 'block'):
            if kind == 'net':
                for key, suffix in NETWORK_SYSFS_EXTRA.items():
                    record['attributes'][key] = fs.read(alias + '/' + suffix)
                record['links']['master'] = fs.resolved(alias + '/master')
                entries = fs.entries(alias)
                if 'tun_flags' in entries:
                    record['attributes']['tun_flags'] = fs.read(alias + '/tun_flags')
                for entry in entries:
                    if entry.startswith('lower_'):
                        record['links'][entry] = fs.resolved(alias + '/' + entry)
            else:
                keys = ['queue/logical_block_size', 'dev']
                if 'dm' in block_entries:
                    keys += ['dm/name', 'dm/uuid']
                if 'md' in block_entries:
                    keys += ['md/level', 'md/array_state', 'md/raid_disks', 'md/degraded']
                if 'bcache' in block_entries:
                    keys += ['bcache/cache_mode', 'bcache/state', 'bcache/running', 'bcache/dirty_data']
                    for key in ('bcache', 'bcache/dev', 'bcache/cache', 'bcache/set'):
                        record['links'][key] = fs.resolved(alias + '/' + key)
                for key in keys:
                    record['attributes'][key] = fs.read(alias + '/' + key)
                dev = value(attribute(record, 'dev'), '')
                if live_devices and re.fullmatch(r'[0-9]+:[0-9]+', dev):
                    attrs = record['attributes']
                    attrs['udev/ID_FS_TYPE'] = udev_fs_type(udev_root, dev)
                    mtd_backed = dev.startswith('31:') or re.search(r'/mtd/mtd[0-9]+/', path)
                    if (not mtd_backed and attrs['udev/ID_FS_TYPE']['status'] != 'known'
                            and value(attrs['size']) != '0'):
                        attrs['blkid/TYPE'] = blkid_fs_type(blkid, device_queries, name.replace('!', '/'), attrs['dev'])
                    if 'dm' in block_entries:
                        attrs['dm/table'] = dm_table(device_root, dev)
                sector = record['attributes']['queue/logical_block_size']
                if sector['status'] == 'not_exposed' and value(attribute(record, 'partition')) is not None:
                    record['attributes']['parent/queue/logical_block_size'] = fs.read(path.rsplit('/', 1)[0] + '/queue/logical_block_size')
                for entry in fs.entries(alias + '/slaves'):
                    record['links']['slave:' + entry] = fs.resolved(alias + '/slaves/' + entry)
        if kind == "input_event":
            record["attributes"]["dev"] = fs.read(alias + "/dev")
        if live_devices and kind == 'video_io':
            record['attributes'].update(device_queries.video(name, record['attributes']['dev']))
        if live_devices and kind == 'display_output':
            card = name.split('-', 1)[0]
            dev = fs.read('class/drm/' + card + '/dev')
            record['attributes']['card_dev'] = dev
        links = (tuple(key for key in ('device', 'nvme-subsystem') if key in block_entries)
                 if kind == 'block' else ('driver', 'iommu_group', 'device', 'nvme-subsystem'))
        for link in links:
            record["links"][link] = fs.resolved(attr_base + "/" + link)
        if kind == 'usb_udc' and value(record['links']['device']):
            controller_path = value(record['links']['device'])
            for entry in fs.entries(controller_path):
                if entry.startswith('supplier:phy:'):
                    record['links'][entry + '/of_node'] = fs.resolved(controller_path + '/' + entry + '/supplier/of_node')
        if kind == 'usb_role':
            record['links']['port_of_node'] = fs.resolved(alias + '/device/of_node')
        if kind == "sas_port":
            native = remove_suffix(path, '/sas_port/' + name)
            for member in fs.entries(native):
                if member.startswith('phy-'):
                    record['links'][member] = fs.resolved(native + '/' + member)
        if kind == "pci":
            record["attributes"]["config"] = fs.read(alias + "/config", binary=True)
        if kind == "mmc_host":
            record["attributes"]["ios"] = fs.read("kernel/debug/" + name + "/ios")
        if kind == "usb":
            vendor = value(record["attributes"]["idVendor"], "")
            device = value(record["attributes"]["idProduct"], "")
            record["id_label"] = usb_names[1].get(vendor + ":" + device, usb_names[0].get(vendor, ""))
        if kind == "pci":
            vendor = remove_prefix(value(record["attributes"]["vendor"], ""), "0x")
            device = remove_prefix(value(record["attributes"]["device"], ""), "0x")
            record["id_label"] = pci_names[1].get(vendor + ":" + device, pci_names[0].get(vendor, ""))
        return record, fs.errors

    root_path = fs.root
    indexes = {index: fs.entries(index) for index in dict.fromkeys(
        index for index, _ in INDEXES.values() if index)}
    jobs = [(kind, index, attributes, name)
            for kind, (index, attributes) in INDEXES.items() if index
            for name in indexes[index]]
    with ThreadPoolExecutor(max_workers=8) as workers:
        for record, errors in workers.map(collect_record, jobs):
            fs.errors.extend(errors)
            if record is not None:
                records.append(record)
    if live_devices:
        collect_displays(records, device_root, fs.errors)
    for record in records:
        path = record['path']
        if path.startswith("devices/platform/"):
            for ancestor in Path(path).parents:
                text = str(ancestor)
                if text in ("devices/platform", "devices", "."):
                    break
                if text not in ancestors:
                    ancestors[text] = {k: fs.resolved(text + "/" + k)
                                       for k in ("driver", "subsystem", "iommu_group")}
    peer_dumps, namespace_replies = {}, {}
    if live_devices:
        try:
            peer_dumps, namespace_replies = collect_veth_peers(link_dump, fs.errors, netns)
        except (ValueError, struct.error) as exc:
            fs.errors.append(query_failure(exc, 'netlink/route/peers'))
    if live_devices and any(r['kind'] == 'bluetooth_controller' for r in records):
        collect_bluetooth(records, fs.errors, system_bus)
    lvm = lvm_report(device_root) if live_devices else unavailable()
    if lvm['status'] not in ('known', 'not_exposed'):
        fs.errors.append(copy.deepcopy(lvm))
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        account = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        account = None
    return {"target": target,
            "collection_account": account,
            "mode": "rootful" if os.geteuid() == 0 else "rootless",
            "effective_uid": os.geteuid(), "cap_eff": cap_eff, "captured_at": now,
            "kernel_release": platform.release(),
            "facts": {"records": records, "ancestors": ancestors,
                      "lvm": lvm, "link_dump": link_dump, "bridge_vlan_dump": bridge_vlan_dump,
                      "peer_dumps": peer_dumps, "namespace_replies": namespace_replies,
                      "pcie_services": fs.entries("bus/pci_express/devices"),
                      "errors": fs.errors}}


def collect_displays(records, device_root, errors):
    cards = {}
    for record in records:
        if record['kind'] == 'display_output':
            ident = value(attribute(record, 'connector_id'), '')
            if ident.isdigit() and 0 < int(ident) <= 0xffffffff:
                cards.setdefault(record['name'].split('-', 1)[0], []).append(record)

    def query(item):
        card, connectors = item
        failures = []
        queries = DeviceQueries(failures, device_root)
        dev = attribute(connectors[0], 'card_dev')
        try:
            fd = queries.open_device('dri/' + card, dev)
        except OSError as exc:
            failure = copy.deepcopy(dev) if dev['status'] != 'known' else queries.failure(exc, 'dev/dri/' + card)
            for record in connectors:
                record['attributes']['drm_connector'] = copy.deepcopy(failure)
            return failures
        try:
            for record in connectors:
                current = attribute(record, 'card_dev')
                if value(current) != value(dev):
                    record['attributes']['drm_connector'] = queries.failure(
                        OSError(errno.ENODEV, 'Card device number changed during collection'), 'dev/dri/' + card)
                    continue
                record['attributes'].update(queries.display(card, int(value(attribute(record, 'connector_id'))), current, fd=fd))
        finally:
            os.close(fd)
        return failures

    with ThreadPoolExecutor(max_workers=8) as workers:
        for failures in workers.map(query, sorted(cards.items())):
            errors.extend(failures)


def validate_target(target):
    if (not isinstance(target, str) or not target or target in ('.', '..')
            or target.startswith('-') or any(c in target for c in ('/', '\\', '\0'))
            or any(c.isspace() for c in target)):
        raise ValueError('Invalid target: ' + repr(target))
    return target


def validate_capture(capture):
    if not isinstance(capture, dict):
        raise ValueError('Invalid capture envelope')
    validate_target(capture.get('target'))
    if (type(capture.get('effective_uid')) is not int or capture['effective_uid'] < 0
            or capture.get('mode') != ('rootful' if capture['effective_uid'] == 0 else 'rootless')):
        raise ValueError('Invalid capture privilege context')
    if (not isinstance(capture.get('captured_at'), str)
            or not isinstance(capture.get('kernel_release'), str)
            or capture.get('cap_eff') is not None
            and (not isinstance(capture['cap_eff'], str) or not re.fullmatch(r'[0-9a-f]+', capture['cap_eff']))
            or capture.get('collection_account') is not None
            and not isinstance(capture['collection_account'], str)):
        raise ValueError('Invalid capture metadata')
    try:
        timestamp = datetime.datetime.fromisoformat(capture['captured_at'].replace('Z', '+00:00'))
        if timestamp.utcoffset() != datetime.timedelta(0):
            raise ValueError('Capture timestamp must be UTC')
    except ValueError as exc:
        raise ValueError('Invalid UTC capture timestamp') from exc
    facts = capture.get('facts')
    fact_names = {'records', 'ancestors', 'pcie_services', 'errors', 'lvm',
                  'link_dump', 'bridge_vlan_dump', 'peer_dumps', 'namespace_replies'}
    if (not isinstance(facts, dict) or facts.keys() - fact_names
            or not isinstance(facts.get('records'), list)
            or not isinstance(facts.get('ancestors', {}), dict)
            or not isinstance(facts.get('pcie_services', []), list)
            or not isinstance(facts.get('errors', []), list)):
        raise ValueError('Invalid capture observations')
    for key in ('link_dump', 'bridge_vlan_dump'):
        if key in facts:
            validate_message_fact(facts[key])
    for key in ('peer_dumps', 'namespace_replies'):
        if key in facts:
            if not isinstance(facts[key], dict):
                raise ValueError('Invalid network query observations')
            for name, item in facts[key].items():
                if key == 'peer_dumps' and not re.fullmatch(r'[0-9]+', name):
                    raise ValueError('Invalid network namespace ID')
                validate_message_fact(item)
    if 'lvm' in facts:
        report = facts['lvm']
        validate_fact(report)
        if report['status'] == 'known':
            if report.get('encoding') != 'base64' or not isinstance(report.get('devices'), dict):
                raise ValueError('Invalid LVM device observations')
            for item in report['devices'].values():
                validate_fact(item, dict)
                if item['status'] == 'known':
                    observed = item['value']
                    if (observed.keys() != {'st_mode', 'st_rdev'}
                            or any(type(n) is not int or n < 0 for n in observed.values())
                            or observed['st_rdev'] > 0xffffffffffffffff):
                        raise ValueError('Invalid LVM device stat')
    for record in facts['records']:
        if (not isinstance(record, dict) or not isinstance(record.get('kind'), str)
                or record['kind'] not in INDEXES
                or not isinstance(record.get('name'), str) or not record['name']
                or not isinstance(record.get('path'), str) or not record['path']
                or record['path'].startswith('/') or '..' in record['path'].split('/')
                or not isinstance(record.get('attributes'), dict)
                or not isinstance(record.get('links'), dict)):
            raise ValueError('Invalid capture device record')
        validate_path(record['path'])
        if 'alias' in record:
            validate_path(record['alias'])
        if 'id_label' in record and not isinstance(record['id_label'], str):
            raise ValueError('Invalid capture ID label')
        required = {'pci': {'vendor', 'device'}, 'block': {'size'}}.get(record['kind'], set())
        if not required <= record['attributes'].keys():
            raise ValueError('Missing required capture attributes for ' + record['kind'])
        if 'wireless_replies' in record:
            replies = record['wireless_replies']
            if (record['kind'] != 'net' or not isinstance(replies, dict)
                    or replies.keys() - {'family', 'interface', 'wiphy', 'stations', 'failure'}):
                raise ValueError('Invalid wireless query observations')
            for item in replies.values():
                validate_message_fact(item)
        if record['kind'] == 'net' and record['attributes'].keys() - NETWORK_SYSFS_FIELDS:
            raise ValueError('Invalid network record attributes')
        for key in QUERY_FIELDS:
            item = record['attributes'].get(key)
            if isinstance(item, dict) and item.get('status') == 'known':
                try:
                    if item.get('query') != key:
                        raise ValueError('Misplaced device query')
                    query_data(item)
                except (ValueError, TypeError, KeyError) as exc:
                    raise ValueError('Invalid device query: ' + key) from exc
        for key, item in record['attributes'].items():
            validate_fact(item, BLUEZ_PROPERTIES.get(record['kind'], {}).get(key, str))
        for item in record['links'].values():
            validate_fact(item)
        validate_radio_record(record)
        for item in record['links'].values():
            if item['status'] == 'known':
                validate_path(item['value'])
        config = record['attributes'].get('config')
        if config and config['status'] == 'known':
            try:
                raw = base64.b64decode(config['value'], validate=True)
            except ValueError as exc:
                raise ValueError('Invalid base64 PCI config') from exc
            if 'bytes_read' in config and config['bytes_read'] != len(raw):
                raise ValueError('PCI config byte count disagrees with raw bytes')
            if config.get('encoding', 'base64') != 'base64':
                raise ValueError('Invalid PCI config encoding')
    for path, links in facts.get('ancestors', {}).items():
        validate_path(path)
        if not isinstance(links, dict):
            raise ValueError('Invalid capture ancestor')
        for item in links.values():
            validate_fact(item)
    if not all(isinstance(s, str) for s in facts.get('pcie_services', [])):
        raise ValueError('Invalid capture PCIe services')
    for item in facts.get('errors', []):
        validate_fact(item)
    return capture


def validate_message_fact(item):
    validate_fact(item, list)
    for _ in message_bodies(item):
        pass


def validate_fact(item, expected=str):
    if (not isinstance(item, dict) or not isinstance(item.get('status'), str)
            or item['status'] not in {'known', *STATUS_TEXT}
            or not isinstance(item.get('sources'), list)
            or not all(isinstance(s, str) for s in item['sources'])
            or item['status'] == 'known' and type(item.get('value')) is not expected
            or item['status'] != 'known' and 'value' in item):
        raise ValueError('Invalid capture fact')
    for source in item['sources']:
        validate_path(source)
    for key in ('bytes_read', 'reported_size'):
        if key in item and (type(item[key]) is not int or item[key] < 0):
            raise ValueError('Invalid capture read length')

    if item['status'] == 'known' and 'encoding' in item and expected is str:
        raw = item['value']
        if item['encoding'] == 'base64':
            length = len(base64.b64decode(raw, validate=True))
        elif item['encoding'] == 'utf-8':
            length = len(raw.encode('utf-8'))
        else:
            raise ValueError('Invalid capture encoding')
        if item.get('bytes_read', length) != length:
            raise ValueError('Capture byte count disagrees with raw bytes')


def validate_path(path):
    if (not isinstance(path, str) or not path or path.startswith('/')
            or any(part in ('', '.', '..') for part in path.split('/')) or '\0' in path):
        raise ValueError('Invalid relative capture path')


def unique_keys(pairs):
    result = {}
    for key, item in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key: ' + key)
        result[key] = item
    return result


def decode_capture(document):
    return validate_capture(json.loads(document, object_pairs_hook=unique_keys))


class CaptureSanitizer:
    """Assign sorted, format-aware identities before either output branch."""

    mac = re.compile(r'(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5,19}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])')
    bluez_mac = re.compile(r'dev_((?:[0-9A-Fa-f]{2}_){5}[0-9A-Fa-f]{2})')
    uuid = re.compile(r'(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f])')
    named = {'name', 'Name', 'Alias', 'manufacturer', 'product', 'model', 'firmware_rev',
             'firmware', 'id_label', 'dm/name', 'dm/table', 'vg_name', 'pv_name', 'peer_name',
             'peer_namespace', 'wlan_ssid', 'target', 'collection_account', 'kernel_release',
             'UUID', 'UUIDs', 'Configuration'}
    text_fields = {'phys', 'serial', 'uniq', 'uevent', 'address', 'peer_address', 'wlan_peer',
                   'Address', 'Device', 'Adapter'}

    def __init__(self):
        self.identities, self.mapping, self.copies = {}, None, {}

    def token(self, family, raw):
        if not raw or raw.lower() in ('none', '(null)'):
            return raw
        prefix = '0x' if raw.lower().startswith('0x') else ''
        compact = raw[len(prefix):].replace('-', '').replace(':', '').lower()
        if family not in ('serial', 'nqn', 'dm', 'lvm') and compact and set(compact) <= {'0', 'f'} and len(set(compact)) == 1:
            return raw
        key = raw if family in ('serial', 'nqn', 'dm', 'lvm') else compact
        self.identities.setdefault(family, set()).add(key)
        if self.mapping is None:
            return raw
        index = self.mapping[family][key]
        if family == 'serial':
            result = 'SN{:06d}'.format(index)
        elif family == 'nqn':
            result = 'nqn.2014-08.org.nvmexpress:uuid:00000000-0000-4000-8000-{:012x}'.format(index)
        elif family == 'dm':
            result = 'sanitized-dm-{:06d}'.format(index)
        elif family == 'lvm':
            result = '{:032d}'.format(index)
        else:
            width = int(family[3:]) * (2 if family.startswith('mac') else 1)
            if family.startswith('mac'):
                result = '02' + format(index, '0{}x'.format(width - 2))
            elif width == 32:
                result = '00000000000040008000{:012x}'.format(index)
            else:
                result = ('5' if width == 16 else '0') + format(index, '0{}x'.format(width - 1))
            if '-' in raw and len(compact) == 32:
                result = '-'.join((result[:8], result[8:12], result[12:16], result[16:20], result[20:]))
            elif ':' in raw:
                result = ':'.join(result[i:i + 2] for i in range(0, len(result), 2))
            if any(c.isupper() for c in raw):
                result = result.upper()
            result = prefix + result
        if len(raw) >= 4:
            self.copies[raw] = result
        return result

    def lvm_id(self, raw):
        compact = raw.replace('-', '')
        result = self.token('lvm', compact)
        if '-' in raw:
            result = '-'.join(result[a:b] for a, b in ((0, 6), (6, 10), (10, 14), (14, 18), (18, 22), (22, 26), (26, 32)))
        if self.mapping is not None:
            self.copies[raw] = result
        return result

    def text(self, raw):
        def bluez(match):
            result = 'dev_' + self.token('mac6', match[1].replace('_', ':')).replace(':', '_')
            if self.mapping is not None:
                self.copies[match[0]] = result
            return result
        raw = self.mac.sub(lambda m: self.token('mac' + str(len(m[0].split(':'))), m[0]), raw)
        raw = self.bluez_mac.sub(bluez, raw)
        return self.uuid.sub(lambda m: self.token('hex32', m[0]), raw)

    def ata(self, raw):
        parts = raw.split()
        try:
            words = [int(w, 16) for w in parts]
            if any(not 0 <= w <= 0xffff for w in words):
                return raw
        except ValueError:
            return raw
        if len(words) >= 20:
            serial = b''.join(w.to_bytes(2, 'big') for w in words[10:20]).decode('ascii', errors='replace').strip(' \x00')
            if serial:
                new = self.token('serial', serial).encode('ascii', errors='replace').ljust(20, b' ')[:20]
                words[10:20] = [int.from_bytes(new[i:i + 2], 'big') for i in range(0, 20, 2)]
        if len(words) >= 112:
            wwn = ''.join(format(w, '04x') for w in words[108:112])
            new = self.token('hex16', wwn)
            words[108:112] = [int(new[i:i + 4], 16) for i in range(0, 16, 4)]
        if self.mapping is None:
            return raw
        if len(words) == 256 and words[255] & 0xff == 0xa5:
            words[255] = 0xa5
            checksum = -sum((w & 0xff) + (w >> 8) for w in words) & 0xff
            words[255] |= checksum << 8
        return re.sub(r'\S+', lambda m: format(words.pop(0), '04x'), raw)

    def pci_config(self, raw):
        data = bytearray(base64.b64decode(raw))
        offset, seen = 256, set()
        while offset >= 256 and offset % 4 == 0 and offset + 4 <= len(data) and offset not in seen:
            seen.add(offset)
            header = int.from_bytes(data[offset:offset + 4], 'little')
            if header in (0, 0xffffffff):
                break
            if header & 0xffff == 3 and offset + 12 <= len(data):
                serial = format(int.from_bytes(data[offset + 4:offset + 12], 'little'), '016x')
                new = self.token('hex16', serial)
                data[offset + 4:offset + 12] = int(new, 16).to_bytes(8, 'little')
            offset = header >> 20
        return base64.b64encode(data).decode('ascii')

    def replace_report_identifiers(self, document, rows):
        identifiers = {row[key] for row in rows for key in ('pv_uuid', 'vg_uuid') if row[key]}

        def replace(match):
            decoded = json.loads(match[0])
            return json.dumps(self.copies[decoded]) if decoded in identifiers else match[0]

        return re.sub(r'"(?:[^"\\]|\\.)*"', replace, document)

    def message_fields(self, item, transform):
        if item['status'] != 'known':
            return
        self.attribute_facts.add(id(item))
        self.typed_facts.add(id(item))
        messages = []
        for body, order in message_bodies(item):
            transform(body, order)
            messages.append(base64.b64encode(body).decode('ascii'))
        item['value'] = messages

    def netlink_macs(self, body, order, offset, kinds, end=None):
        for kind, first, last in netlink_attribute_offsets(body, offset, len(body) if end is None else end, order):
            if kind in kinds and 6 <= last - first <= 20:
                address = ':'.join(format(byte, '02x') for byte in body[first:last])
                replacement = self.token('mac' + str(last - first), address)
                body[first:last] = bytes.fromhex(replacement.replace(':', ''))

    def link_macs(self, body, order):
        self.netlink_macs(body, order, 16, {1, 2, 54})
        for kind, first, last in netlink_attribute_offsets(body, 16, len(body), order):
            if kind != 18:  # IFLA_LINKINFO
                continue
            info = {kind: (start, end) for kind, start, end in
                    netlink_attribute_offsets(body, first, last, order)}
            start, end = info.get(4, (0, 0))
            if body[start:end] == b'bond\0' and 5 in info:
                start, end = info[5]
                self.netlink_macs(body, order, start, {4}, end=end)

    def edid(self, raw):
        data = bytearray(base64.b64decode(raw))

        def serial(start, end):
            original = bytes(data[start:end])
            replaced = self.token('serial', edid_text(original)).encode('ascii')
            if self.mapping is not None and replaced != edid_text(original).encode('ascii'):
                size = end - start
                data[start:end] = replaced[:size].ljust(size, b' ')

        def number(start):
            original = data[start:start + 4]
            replacement = self.token('hex8', original.hex())
            data[start:start + 4] = bytes.fromhex(replacement)

        for start, block in edid_blocks(data):
            if start == 0:
                number(12)
                for offset in range(54, 126, 18):
                    if block[offset:offset + 5] == b'\0\0\0\xff\0':
                        serial(offset + 5, offset + 18)
            elif block[0] == 0x70:
                for offset, tag, section in displayid_blocks(block):
                    payload = start + offset + 3
                    if tag in (0x00, 0x20) and len(section) >= 12:
                        number(payload + 5)
                    elif tag == 0x0a:
                        serial(payload, payload + len(section))
                end = start + 5 + block[2]
                if end < start + 127 and sum(block[1:5 + block[2] + 1]) % 256 == 0:
                    data[end] = -sum(data[start + 1:end]) % 256
            data[start + 127] = -sum(data[start:start + 127]) % 256
        return base64.b64encode(data).decode('ascii')

    def fields(self, capture):
        self.attribute_facts, self.typed_facts = set(), set()
        for record in capture['facts']['records']:
            for key, item in record['attributes'].items():
                self.attribute_facts.add(id(item))
                if item['status'] != 'known':
                    # Malformed optional query values can still contain identifiers.
                    if isinstance(item.get('raw_value'), str):
                        self.text(item['raw_value'])
                    continue
                original = item['value']
                raw = value(item)
                if not isinstance(raw, str):
                    self.typed_facts.add(id(item))
                    continue
                if key in ('serial', 'uniq') and raw and not self.mac.fullmatch(raw):
                    item['value'] = self.token('serial', raw)
                elif key == 'subsysnqn' and raw and raw != 'nqn.2014-08.org.nvmexpress.discovery':
                    item['value'] = self.token('nqn', raw)
                elif key in ('uuid', 'nguid', 'eui', 'sas_address'):
                    width = 16 if key in ('eui', 'sas_address') else 32
                    item['value'] = self.token('hex' + str(width), raw)
                elif key == 'dm/uuid':
                    match = re.fullmatch(r'LVM-([A-Za-z0-9]{32})([A-Za-z0-9]{32})(.*)', raw)
                    item['value'] = ('LVM-' + self.lvm_id(match[1]) + self.lvm_id(match[2]) + match[3]
                                     if match else self.token('dm', raw))
                    if self.mapping is not None:
                        self.copies[raw] = item['value']
                elif record['kind'] == 'ata_device' and key == 'id':
                    item['value'] = self.ata(raw)
                elif record['kind'] == 'pci' and key == 'config':
                    item['value'] = self.pci_config(raw)
                elif record['kind'] == 'display_output' and key == 'edid' and item.get('encoding') == 'base64':
                    item['value'] = self.edid(raw)
                elif key in self.text_fields:
                    self.text(raw)
                    continue
                else:
                    # Numeric measurements and protocol identifiers must never be
                    # mistaken for a serial with the same textual spelling.
                    self.typed_facts.add(id(item))
                    continue
                self.typed_facts.add(id(item))
                if item['value'] != original and item.get('encoding') == 'utf-8':
                    start = len(original) - len(original.lstrip())
                    end = len(original.rstrip())
                    item['value'] = original[:start] + item['value'] + original[end:]
                elif item['value'] != original and item.get('operation') == 'read_text':
                    item['value'] = base64.b64encode(item['value'].encode('utf-8')).decode('ascii')
                if self.mapping is not None and item['value'] != original and 'bytes_read' in item:
                    binary = item.get('encoding') == 'base64' or (record['kind'] == 'pci' and key == 'config')
                    item['bytes_read'] = (len(base64.b64decode(item['value'])) if binary
                                          else len(item['value'].encode('utf-8')))
            for key, item in record.get('wireless_replies', {}).items():
                if key in ('interface', 'stations'):
                    self.message_fields(item, lambda body, order: self.netlink_macs(body, order, 4, {6}))
        facts = capture['facts']
        for item in (facts.get('link_dump', unavailable()), facts.get('bridge_vlan_dump', unavailable()),
                     *facts.get('peer_dumps', {}).values()):
            self.message_fields(item, self.link_macs)
        report = capture['facts'].get('lvm', {})
        if value(report) is not None:
            self.attribute_facts.add(id(report))
            self.typed_facts.add(id(report))
            rows = lvm_rows(report)
            for row in rows:
                for key in ('pv_uuid', 'vg_uuid'):
                    self.lvm_id(row[key])
            if self.mapping is not None:
                document = base64.b64decode(report['value']).decode('utf-8')
                document = self.replace_report_identifiers(document, rows)
                report['value'] = base64.b64encode(document.encode('utf-8')).decode('ascii')

    def strings(self, obj, replace=False, key='', protected=False):
        if isinstance(obj, dict):
            result = {}
            for k, v in obj.items():
                if not replace:
                    self.text(k)
                new_key = self.replace_copies(k) if replace else k
                if k in ('value', 'raw_value') and (protected or id(obj) in (
                        self.typed_facts if replace else self.attribute_facts)):
                    result[new_key] = v
                else:
                    result[new_key] = self.strings(v, replace, k, k in self.named)
            if (replace and result.get('status') == 'known' and 'bytes_read' in result
                    and result['value'] != obj['value']):
                result['bytes_read'] = len(result['value'].encode('utf-8'))
            return result
        if isinstance(obj, list):
            return [self.strings(v, replace, key) for v in obj]
        if not isinstance(obj, str):
            return obj
        if key in self.named and not (key == 'name' and self.bluez_mac.fullmatch(obj)):
            return obj
        if not replace:
            self.text(obj)
            return obj
        return self.replace_copies(obj)

    def replace_copies(self, text):
        return self.copy_pattern.sub(lambda m: self.copies[m[0]], text) if self.copy_pattern else text

    def run(self, capture):
        # Discovery and replacement have identical traversal, with assignments frozen
        # between passes. No state or lookup table is added to the capture.
        discovery = copy.deepcopy(capture)
        self.fields(discovery)
        self.strings(discovery)
        self.mapping = {family: {original: i for i, original in enumerate(sorted(values), 1)}
                        for family, values in self.identities.items()}
        result = copy.deepcopy(capture)
        self.fields(result)
        self.strings(result)
        self.copy_pattern = (re.compile(r'(?<![A-Za-z0-9])(?:' + '|'.join(
            re.escape(s) for s in sorted(self.copies, key=lambda s: (-len(s), s))) + r')(?![A-Za-z0-9])')
            if self.copies else None)
        return validate_capture(self.strings(result, replace=True))


def sanitize_capture(capture):
    """Return a generic capture accepted by the ordinary replay validator."""
    return CaptureSanitizer().run(validate_capture(capture))


def attribute(record, name):
    return record.get("attributes", {}).get(name, unavailable())


def number(item):
    if item["status"] != "known":
        return copy.deepcopy(item)
    match = re.search(r"[+-]?\d+(?:\.\d+)?", str(item["value"]))
    if not match:
        return unavailable("unknown", item["sources"], raw=item["value"])
    n = float(match[0])
    return fact(int(n) if n.is_integer() else n, sources=item["sources"])


def aggregate(speed, width, multiplier=1e9, inactive_zero=False):
    if inactive_zero and value(width) == 0:
        return unavailable("inactive", width["sources"])
    if speed["status"] == width["status"] == "known":
        return fact(int(speed["value"] * width["value"] * multiplier),
                    sources=list(dict.fromkeys(speed["sources"] + width["sources"])))
    for status in ("permission_denied", "device_gone", "read_error", "unknown", "not_exposed", "not_applicable"):
        for item in (speed, width):
            if item["status"] == status:
                return unavailable(status, item["sources"])
    return unavailable()


def pcie_info(record, capture):
    config = attribute(record, "config")
    raw = base64.b64decode(value(config, ""))
    source = config.get("sources", [])
    limited = False
    cap_eff = capture.get('cap_eff')
    if len(raw) >= 16 and cap_eff is not None and not int(cap_eff, 16) & (1 << 21):
        limit = 128 if (raw[14] & 127) == 2 else 64
        limited = len(raw) == limit and config.get("reported_size", limit) > limit
    fallback = unavailable("permission_denied" if limited else
                           config["status"] if config["status"] != "known" else "not_exposed", source)
    decoded = {}
    if len(raw) >= 64 and raw[6] & 16:
        pointer, seen = raw[0x34] & 0xfc, set()
        while 64 <= pointer < min(256, len(raw)) and pointer not in seen:
            seen.add(pointer)
            if pointer + 2 > len(raw):
                break
            if raw[pointer] == 0x10:
                def integer(offset, length):
                    start = pointer + offset
                    return int.from_bytes(raw[start:start + length], "little") if start + length <= len(raw) else None
                flags = integer(2, 2)
                def register_fact(value, offset, register):
                    return fact(value, sources=source, register=register, offset=pointer + offset)
                if flags is not None:
                    role = PORT_TYPES.get((flags >> 4) & 15)
                    decoded["port_type"] = register_fact(role, 2, 'PCI Express Capabilities') if role else unavailable("unknown", source)
                capabilities, status = integer(12, 4), integer(18, 2)
                if capabilities is not None:
                    maximum = PCIE_SPEEDS.get(capabilities & 15)
                    maximum_register, maximum_offset = 'Link Capabilities', 12
                    vector = integer(44, 4) if flags is not None and flags & 15 >= 2 else None
                    if vector is not None:
                        supported = [rate for bit, rate in PCIE_SPEEDS.items() if vector & (1 << bit)]
                        if supported:
                            maximum = max(supported)
                            maximum_register, maximum_offset = 'Link Capabilities 2', 44
                    if maximum:
                        decoded["maximum_speed_gtps"] = register_fact(maximum, maximum_offset, maximum_register)
                    decoded["maximum_width"] = register_fact((capabilities >> 4) & 63, 12, 'Link Capabilities')
                if status is not None:
                    speed = PCIE_SPEEDS.get(status & 15)
                    if speed:
                        decoded["current_speed_gtps"] = register_fact(speed, 18, 'Link Status')
                    decoded["current_width"] = register_fact((status >> 4) & 63, 18, 'Link Status')
                break
            pointer = raw[pointer + 1] & 0xfc
    result = {"port_type": decoded.get("port_type", copy.deepcopy(fallback)),
              'decoded': decoded, 'disagreements': {}}
    for field, attr in (("current_speed_gtps", "current_link_speed"),
                        ("current_width", "current_link_width"),
                        ("maximum_speed_gtps", "max_link_speed"),
                        ("maximum_width", "max_link_width")):
        candidate = number(attribute(record, attr))
        if candidate['status'] == 'known' and field in decoded and value(candidate) != value(decoded[field]):
            result['disagreements'][field] = {'text': copy.deepcopy(candidate), 'config': copy.deepcopy(decoded[field])}
        if candidate["status"] != "known":
            candidate = decoded.get(field, copy.deepcopy(fallback) if fallback["status"] == "permission_denied" else candidate)
        result[field] = candidate
    if result["port_type"]["status"] != "known":
        for service in capture["facts"].get("pcie_services", []):
            match = re.fullmatch(re.escape(record["name"]) + r":pcie([0-9a-f]+)", service)
            if match:
                role = PORT_TYPES.get(4 + (int(match[1], 16) >> 8))
                if role:
                    result["port_type"] = fact(role, sources=["bus/pci_express/devices/" + service])
                    break
    return result


def mmc_rate(item):
    if item["status"] != "known":
        return copy.deepcopy(item)
    fields = dict(re.findall(r"^([^:\n]+):\s*([^\n]*)", item["value"], re.M))
    clock = fields.get("actual clock", fields.get("clock", ""))
    width = re.search(r"\((\d+) bits?\)", fields.get("bus width", ""))
    hz = re.match(r"(\d+)", clock)
    if not hz or not width:
        return unavailable("unknown", item["sources"])
    timing = fields.get("timing spec", "").lower()
    if int(hz[1]) == 0 or re.search(r"\(off\)", fields.get("power mode", "")):
        return unavailable("inactive", item["sources"])
    if any(s in timing for s in ("ddr", "hs400")):
        factor = 2
    elif any(s in timing for s in ("legacy", "high speed", "hi-speed", "sdr", "hs200")):
        factor = 1
    else:
        return unavailable("unknown", item["sources"])
    return fact(int(hz[1]) * int(width[1]) * factor, sources=item["sources"],
                clock_basis="actual" if "actual clock" in fields else "configured")


def iommu(links):
    group = links.get("iommu_group", unavailable())
    if group["status"] != "known":
        return copy.deepcopy(group)
    try:
        return fact(int(group["value"].rsplit("/", 1)[-1]), sources=group["sources"])
    except ValueError:
        return unavailable("unknown", group["sources"])


def network_link_summary(record):
    rate = unavailable('not_applicable')
    parts = [record['name']]
    if not is_wlan(record):
        speed = number(attribute(record, 'speed'))
        carrier = attribute(record, 'carrier')
        if value(carrier) == '0':
            rate = unavailable('inactive', carrier['sources'])
        elif value(speed) is not None and value(speed) <= 0:
            rate = unavailable('unknown', speed['sources'])
        else:
            rate = aggregate(speed, fact(1), 1e6)
        if rate['status'] in ('known', 'inactive'):
            parts.append(format_rate(rate))
        duplex = value(attribute(record, 'duplex'))
        if duplex in ('full', 'half'):
            parts.append(duplex)
    state = value(attribute(record, 'operstate'))
    if state:
        parts.append(state)
    return ' · '.join(parts), rate


def build_topology(capture):
    nodes, paths = {}, {}
    records = copy.deepcopy(capture["facts"]["records"])
    interpret_links(records, capture["facts"])
    for record in records:
        if record['kind'] == 'block' and 'parent/queue/logical_block_size' in record['attributes']:
            record['attributes']['queue/logical_block_size'] = record['attributes']['parent/queue/logical_block_size']
        if record['kind'] == 'net' and is_wlan(record) and 'wireless_replies' in record:
            interpret_wireless(record, record['wireless_replies'])
    for record in records:
        if record["kind"] in ("ata_port", "ata_link", "ata_device", "scsi_host", "scsi_device",
                              'sas_phy', 'sas_port', 'sas_expander'):
            suffix = "/" + record["kind"] + "/" + record["name"]
            if record["path"].endswith(suffix):
                record["path"] = record["path"][:-len(suffix)]
    by_kind = {kind: [r for r in records if r["kind"] == kind] for kind in INDEXES}

    def add(kind, name, path="", parent="system", label=None, **extra):
        ident = "system" if kind == "system" else kind + ":" + (path or name)
        if ident in nodes:
            return nodes[ident]
        node = {"id": ident, "kind": kind, "name": name, "sysfs_path": path,
                "parent": parent, "label": label or name, "iommu_group": unavailable(),
                "current_rate": unavailable("not_applicable"),
                "max_rate": unavailable("not_applicable"), "block_devices": [],
                "character_devices": [], **extra}
        nodes[ident] = node
        if path:
            paths[path] = ident
        return node

    def nearest(path, kinds=None):
        candidates = [(len(p), ident) for p, ident in paths.items()
                      if path.startswith(p + "/") and (kinds is None or nodes[ident]["kind"] in kinds)]
        return max(candidates)[1] if candidates else "system"

    def driver(record):
        item = record.get("links", {}).get("driver", unavailable())
        return fact(value(item).rsplit("/", 1)[-1], sources=item["sources"]) if value(item) else copy.deepcopy(item)

    def controller(path, kind="storage_controller"):
        owner = nearest(path + "/child", {"pci", "usb", "usb_controller", "storage_controller"})
        if owner != "system":
            return owner
        candidates = [(len(p), p, data) for p, data in capture["facts"].get("ancestors", {}).items()
                      if path.startswith(p + "/") or path == p]
        for _, p, data in sorted(candidates, reverse=True):
            if value(data.get("driver", {})):
                name = p.rsplit('/', 1)[-1]
                driver_name = value(data['driver']).rsplit('/', 1)[-1]
                return add(kind, name, p, label=name + ' · ' + driver_name, iommu_group=iommu(data),
                           driver=fact(value(data["driver"]).rsplit("/", 1)[-1], sources=data["driver"]["sources"]))["id"]
        return add(kind, path.rsplit("/", 1)[-1], path)["id"]

    add("system", capture["target"], parent=None, label=capture["target"] + " — I/O tree")
    for record in by_kind["pci"]:
        path = record["path"]
        match = re.search(r"(?:^|/)pci([0-9a-f]{4}:[0-9a-f]{2})(?:/|$)", path)
        if not match:
            continue
        root_path = path[:match.end()].rstrip("/")
        root_parent = 'system'
        native_path = root_path.rpartition('/')[0]
        if native_path.startswith('devices/platform/'):
            ancestors = capture['facts'].get('ancestors', {})
            candidates = [(len(p), p, info) for p, info in ancestors.items()
                          if (p == native_path or native_path.startswith(p + '/'))
                          and (value(info.get('driver', {})) or
                               value(info.get('subsystem', {})) == 'bus/platform')]
            if candidates:
                _, native_path, info = max(candidates)
            else:
                info = ancestors.get(native_path, {})
            host_driver = driver({'links': info})
            host_name = native_path.rsplit('/', 1)[-1]
            root_parent = add('pci_controller', host_name, native_path,
                              label=host_name + (' · ' + value(host_driver) if value(host_driver) else ''),
                              driver=host_driver, iommu_group=iommu(info))['id']
        add("pci_root", match[1], root_path, root_parent, address=match[1], label=match[1])
        attrs = record["attributes"]
        ids = ":".join(remove_prefix(value(attrs[k], "?"), "0x") for k in ("vendor", "device"))
        label = record["name"] + "  " + record.get("id_label", "") + " [" + ids + "]"
        pcie = pcie_info(record, capture)
        add("pci", record["name"], path, label=label, address=record["name"],
            iommu_group=iommu(record["links"]), driver=driver(record), pcie=pcie,
            current_rate=aggregate(pcie["current_speed_gtps"], pcie["current_width"], inactive_zero=True),
            max_rate=aggregate(pcie["maximum_speed_gtps"], pcie["maximum_width"]), observations=record)
    for node in list(nodes.values()):
        if node["kind"] == "pci":
            node["parent"] = nearest(node["sysfs_path"], {"pci", "pci_root"})
    for node in list(nodes.values()):
        if node["kind"] == "pci" and value(node["pcie"]["port_type"]) == "downstream_port":
            parent = nodes[node["parent"]]
            if parent["kind"] == "pci" and parent["pcie"]["port_type"]["status"] != "known":
                parent["pcie"]["port_type"] = fact("upstream_port", sources=node["pcie"]["port_type"]["sources"],
                                                        basis="owns an exported downstream port")

    ancestors = capture['facts'].get('ancestors', {})
    udc_ports = {}
    for record in by_kind['usb_udc']:
        parent_path = record['path'].rsplit('/', 1)[0]
        controller_path = value(record['links'].get('device', {}), remove_suffix(parent_path, '/udc'))
        if not controller_path.startswith('devices/') or controller_path.startswith('devices/virtual/'):
            continue
        controller_node = nodes.get(paths.get(controller_path))
        if controller_node is None:
            info = ancestors.get(controller_path, {})
            controller_driver = driver({'links': info})
            name = controller_path.rsplit('/', 1)[-1]
            controller_node = add('usb_controller', name, controller_path, nearest(controller_path, {'pci'}),
                                  label=name + (' · ' + value(controller_driver) if value(controller_driver) else ''),
                                  driver=controller_driver, iommu_group=iommu(info))
        controller_node.setdefault('udc_observations', []).append(record)
        otg = attribute(record, 'is_otg')
        if value(otg) == '1':
            controller_node['dual_role'] = unavailable('unknown', otg['sources'])
        for key, item in record['links'].items():
            if key.startswith('supplier:phy:'):
                match = re.fullmatch(r'(firmware/devicetree/base/.+)/pads/[^/]+/lanes/(usb2-\d+)', value(item, ''))
                if match:
                    port = match[1] + '/ports/' + match[2]
                    udc_ports.setdefault(port, set()).add(controller_node['id'])

    for record in by_kind['usb_gadget']:
        path = record['path']
        parent = nearest(path, {'usb_controller', 'pci'})
        add('usb_gadget', record['name'], path, parent,
            driver=driver(record), iommu_group=iommu(record['links']), observations=record)

    for record in sorted(by_kind["usb"], key=lambda r: (r["path"].count("/"), natural(r["name"]))):
        attrs = record["attributes"]
        if re.fullmatch(r'\d+-[\d.]+:\d+\.\d+', record['name']):
            owner = nearest(record['path'], {'usb'})
            if owner != 'system':
                nodes[owner].setdefault('interfaces', []).append(record)
            continue
        path = record["path"]
        parent = nearest(path, {"pci", "usb", "usb_controller"})
        if parent == "system":
            parent = controller(path.rsplit("/", 1)[0], "usb_controller")
        label = " ".join(filter(None, [record["name"], value(attribute(record, 'manufacturer')), value(attribute(record, 'product')) or record.get("id_label")]))
        root_hub = re.fullmatch(r'usb\d+', record['name']) is not None
        speed = number(attribute(record, 'speed'))
        if root_hub and value(speed, 1) <= 0:
            speed = unavailable('unknown', speed['sources'])
        rate = aggregate(speed, fact(1), 1e6)
        add('usb', record['name'], path, parent, label, root_hub=root_hub,
            current_rate=unavailable('not_applicable') if root_hub else rate,
            max_rate=rate if root_hub else unavailable(), observations=record)

    for record in by_kind['usb_role']:
        parent_path = record['path'].rsplit('/', 1)[0]
        owner = value(record['links'].get('device', {}), remove_suffix(parent_path, '/usb_role'))
        port = value(record['links'].get('port_of_node', {}))
        controllers = udc_ports.get(port, set()).copy()
        direct = nodes.get(paths.get(owner))
        if direct and (direct['kind'] == 'usb_controller' or 'udc_observations' in direct
                       or (direct['kind'] == 'pci' and value(attribute(direct['observations'], 'class'), '').startswith('0x0c03'))):
            controllers.add(direct['id'])
        for ident in controllers:
            nodes[ident].setdefault('usb_role_observations', []).append(record)
    for node in nodes.values():
        if 'usb_role_observations' not in node:
            continue
        roles = [attribute(record, 'role') for record in node['usb_role_observations']]
        readings = {value(role) for role in roles if role['status'] == 'known'}
        sources = sorted({source for role in roles for source in role['sources']})
        if len(readings) == 1:
            node['dual_role'] = fact(readings.pop(), sources=sources)
        elif readings or len({role['status'] for role in roles}) > 1:
            node['dual_role'] = unavailable('unknown', sources)
        else:
            node['dual_role'] = unavailable(roles[0]['status'], sources)

    bluetooth_controllers = {}
    for record in by_kind['bluetooth_controller']:
        path = record['path']
        if '/virtual/' in path:
            continue
        parent = nearest(path, {'pci', 'usb'})
        label = record['name']
        identity = value(attribute(record, 'Name')) or value(attribute(record, 'Alias'))
        if identity:
            label += ' · ' + identity
        node = add('bluetooth_controller', record['name'], path, parent, label,
                   observations=record, iommu_group=iommu(record['links']))
        bluetooth_controllers['/org/bluez/' + record['name']] = node['id']

    bluetooth_devices = {'/' + r['path'][len('dbus/org.bluez/'):]: r
                         for r in by_kind['bluetooth_device'] if r['path'].startswith('dbus/org.bluez/')}
    for record in by_kind['bluetooth_audio']:
        device = bluetooth_devices.get(value(attribute(record, 'Device')))
        if not device:
            continue
        parent = bluetooth_controllers.get(value(attribute(device, 'Adapter')))
        if parent is None:
            continue
        uuid = value(attribute(record, 'UUID'), '').lower()
        direction = {'0000110a-0000-1000-8000-00805f9b34fb': 'playback',
                     '0000110b-0000-1000-8000-00805f9b34fb': 'capture'}.get(uuid)
        identity = (value(attribute(device, 'Name')) or value(attribute(device, 'Alias'))
                    or value(attribute(device, 'Address')) or record['name'])
        add('bluetooth_audio', record['name'], record['path'], parent,
            record['name'] + (' · ' + identity if identity != record['name'] else ''),
            observations=record, device_observations=device,
            direction=direction, io_direction=(fact('Output (playback)' if direction == 'playback' else 'Input (capture)',
                                                    sources=attribute(record, 'UUID')['sources'])
                                               if direction else unavailable('unknown', attribute(record, 'UUID')['sources'])))

    def multimedia_owner(record):
        path = record['path']
        if '/virtual/' in path:
            return None
        parent = nearest(path, {'pci', 'usb'})
        if parent != 'system':
            return parent
        if path.startswith('devices/platform/'):
            return controller(path.rsplit('/sound/', 1)[0].rsplit('/drm/', 1)[0].rsplit('/video4linux/', 1)[0],
                              'multimedia_controller')
        return None

    for kind in ('display_output', 'video_io', 'audio_card'):
        for record in by_kind[kind]:
            parent = multimedia_owner(record)
            if parent is None:
                continue
            label = record['name']
            identity = value(attribute(record, 'id' if kind == 'audio_card' else 'name'))
            if identity:
                label += ' · ' + identity
            node = add(kind, record['name'], record['path'], parent, label, observations=record)
            if kind == 'display_output':
                node['io_direction'] = fact('Output', sources=[record.get('alias', record['path'])])
                node['current_mode'] = display_mode(record)
                status = value(attribute(record, 'status'))
                if status == 'connected':
                    model, form, size_mm, advertised_modes = display_sink(record)
                    diagonal = f'{round(math.hypot(*size_mm) / 25.4, 1):g}″' if size_mm else ''
                    title = ' · '.join(part for part in (model, diagonal) if part)
                    add('display_sink', record['path'], parent=node['id'], label=title or form,
                        model=model, title=title, form=form, size_mm=size_mm, advertised_modes=advertised_modes)
                elif status == 'disconnected' and node['current_mode']['status'] == 'known':
                    add('display_sink', record['path'], parent=node['id'], label='unconnected',
                        title='unconnected', form='Display', unconnected=True)
            if kind == 'video_io':
                state = video_state(record)
                node['io_direction'] = state['direction']
                node['configured_formats'] = state['formats']
                node['device_path'] = '/dev/' + record['name']
    for record in by_kind['audio_pcm']:
        parent = nearest(record['path'], {'audio_card'})
        if parent == 'system' or '/virtual/' in record['path']:
            continue
        direction = 'playback' if record['name'].endswith('p') else 'capture'
        add('audio_pcm', record['name'], record['path'], parent,
            direction=direction, device_path='/dev/snd/' + record['name'], observations=record,
            io_direction=fact('Output (playback)' if direction == 'playback' else 'Input (capture)',
                              sources=[record.get('alias', record['path'])]))
    for card in [n for n in nodes.values() if n['kind'] == 'audio_card']:
        endpoints = [n for n in nodes.values() if n['parent'] == card['id'] and n['kind'] == 'audio_pcm']
        directions = {n['direction'] for n in endpoints}
        sources = list(dict.fromkeys(s for n in endpoints for s in n['io_direction']['sources']))
        card['io_direction'] = (fact('Input/output' if len(directions) == 2 else
                                    'Input (capture)' if 'capture' in directions else 'Output (playback)',
                                    sources=sources) if directions else unavailable('unknown'))

    for record in by_kind['input_event']:
        bus = value(attribute(record, 'id/bustype'), '').lower()
        if bus == '0003':
            parent = nearest(record['path'], {'usb'})
        elif bus == '0005':
            parent = nearest(record['path'], {'bluetooth_controller'})
            if parent == 'system':
                phys = value(attribute(record, 'phys'), '').lower().split('/', 1)[0]
                owners = {ident for ident in bluetooth_controllers.values()
                          if phys and value(attribute(nodes[ident]['observations'], 'Address'), '').lower() == phys}
                if not owners:
                    uniq = value(attribute(record, 'uniq'), '').lower()
                    owners = {bluetooth_controllers[value(attribute(dev, 'Adapter'))]
                              for dev in bluetooth_devices.values()
                              if uniq and value(attribute(dev, 'Address'), '').lower() == uniq
                              and value(attribute(dev, 'Adapter')) in bluetooth_controllers}
                parent = next(iter(owners)) if len(owners) == 1 else 'system'
        else:
            continue
        if parent == 'system':
            continue
        label = record['name']
        name = value(attribute(record, 'name'))
        if name:
            label += ' · ' + name
        add('input_event', record['name'], record['path'], parent, label,
            observations=record, device_path='/dev/input/' + record['name'])

    for record in by_kind["net"]:
        path = record['path']
        wlan = is_wlan(record)
        if '/virtual/' in path or (value(attribute(record, 'type')) != '1' and not wlan):
            continue
        parent = nearest(path, {'pci', 'usb', 'usb_gadget'})
        if parent == 'system':
            parent = controller(path.rsplit('/net/', 1)[0], 'network_controller')
        label, rate = network_link_summary(record)
        if wlan:
            radio_rates = {side: number(attribute(record, 'wlan_' + side + '_bitrate')) for side in ('tx', 'rx')}
            for side, item in radio_rates.items():
                if value(attribute(record, 'carrier')) == '0':
                    radio_rates[side] = unavailable('inactive', attribute(record, 'carrier')['sources'])
                elif value(item) is not None and value(item) <= 0:
                    radio_rates[side] = unavailable('unknown', item['sources'])
            rate = directional_color_rate(radio_rates)
            maxima = wireless_maximum(record)
        interface = add('network_interface', record['name'], path, parent, label,
                        wlan=wlan, current_rate=rate, max_rate=unavailable(), observations=record)
        if wlan:
            interface.update(radio_rates=radio_rates, radio_maxima=maxima, max_rate=directional_color_rate(maxima))
        peer = value(attribute(record, 'wlan_peer'))
        if wlan and peer and value(attribute(record, 'wlan_iftype')) == '2' and value(attribute(record, 'carrier')) != '0':
            ssid = value(attribute(record, 'wlan_ssid'))
            identity = base64.b64decode(ssid).decode('utf-8', errors='replace') if ssid is not None else ''
            ap_record = {'kind': 'net', 'name': peer, 'path': path,
                         'attributes': {k: copy.deepcopy(attribute(record, k)) for k in ('wlan_peer', 'wlan_ssid')}, 'links': {}}
            add('wireless_ap', peer, path + '/access_point', interface['id'],
                peer + (' · ' + identity if identity else ''), observations=ap_record,
                current_rate=copy.deepcopy(rate), radio_rates=copy.deepcopy(radio_rates))

    for record in by_kind["ata_port"]:
        parent = nearest(record["path"])
        if parent == "system":
            parent = controller(record["path"])
        add("ata_port", record["name"], record["path"], parent,
            current_rate=unavailable(), max_rate=unavailable(), observations=record)
    for record in by_kind["ata_link"]:
        ident = nearest(record["path"], {"ata_port"})
        if ident == "system":
            continue
        port = nodes[ident]
        port["current_rate"] = aggregate(number(attribute(record, "sata_spd")), fact(1))
        port["max_rate"] = aggregate(number(attribute(record, "hw_sata_spd_limit")), fact(1))
        port["link_observations"] = record

    for record in by_kind["scsi_host"]:
        parent = nearest(record["path"])
        if parent == "system":
            parent = controller(record["path"])
        add("scsi_host", record["name"], record["path"], parent, observations=record)
    # Build all SAS identities before assigning parents: PHYs can be siblings of
    # ports in sysfs, with membership exported only through port symlinks.
    sas_records = [r for r in records if r['kind'] in ('sas_phy', 'sas_port', 'sas_expander')]
    sas_nodes = {}
    for record in sas_records:
        kind = record['kind']
        node = add(kind, record['name'], record['path'], observations=record,
                   current_rate=unavailable(), max_rate=unavailable())
        if kind == 'sas_phy':
            node['current_rate'] = aggregate(number(attribute(record, 'negotiated_linkrate')), fact(1))
            node['max_rate'] = aggregate(number(attribute(record, 'maximum_linkrate_hw')), fact(1))
        sas_nodes[record['path']] = node
    for record in sorted(sas_records, key=lambda r: r['path'].count('/')):
        node = sas_nodes[record['path']]
        parent = nearest(record['path'])
        if parent == 'system':
            parent = controller(record['path'].rsplit('/', 1)[0])
        node['parent'] = parent
    for record in sas_records:
        node = sas_nodes[record['path']]
        if record['kind'] == 'sas_port':
            members = []
            for name, link in record['links'].items():
                if not name.startswith('phy-') or link['status'] != 'known':
                    continue
                path = value(link)
                path = re.sub(r'/sas_phy/[^/]+$', '', path)
                phy = sas_nodes.get(path)
                if phy and phy['kind'] == 'sas_phy' and phy not in members:
                    phy['parent'] = node['id']
                    members.append(phy)
            if members:
                node['phy_members'] = [phy['id'] for phy in members]
                for field in ('current_rate', 'max_rate'):
                    readings = [phy[field] for phy in members]
                    sources = list(dict.fromkeys(s for r in readings for s in r['sources']))
                    missing = next((r for r in readings if r['status'] != 'known'), None)
                    node[field] = (unavailable(missing['status'], sources) if missing is not None else
                                   fact(sum(value(r) for r in readings), sources=sources,
                                        basis='explicit SAS port PHY membership'))
    sata_ports = {}
    for record in by_kind["scsi_device"]:
        path = record["path"]
        ata = nearest(path, {"ata_port"})
        parent = nearest(path)
        match = re.search(r"^(.*?/target[^/]+)/", path)
        if match:
            target_path = match[1]
            parent = add("scsi_target", target_path.rsplit("/", 1)[-1], target_path, nearest(target_path))["id"]
        label = " ".join(filter(None, [record["name"], value(attribute(record, "vendor")), value(attribute(record, "model"))]))
        node = add("scsi_device", record["name"], path, parent, label, observations=record)
        transport_owner = nearest(path, {'usb', 'ata_port', 'sas_port', 'sas_phy', 'sas_expander'})
        transport_kind = nodes[transport_owner]['kind']
        node['transport'] = ('USB' if transport_kind == 'usb' else
                             'SATA' if transport_kind == 'ata_port' else
                             'SAS' if transport_kind in ('sas_port', 'sas_phy', 'sas_expander') else 'SCSI')
        if ata != "system":
            port = nodes[ata]
            sata_ports[node["id"]] = port
            node["current_rate"] = copy.deepcopy(port["current_rate"])
            node["max_rate"] = unavailable()
            for device in by_kind["ata_device"]:
                if device["path"].startswith(port["sysfs_path"] + "/"):
                    identity = attribute(device, "id")
                    node['ata_identity'] = {key: copy.deepcopy(identity) if identity['status'] != 'known'
                                            else unavailable('unknown', identity['sources'])
                                            for key in ('model', 'serial', 'firmware')}
                    try:
                        words = [int(w, 16) for w in value(identity, "").split()]
                        for key, start, end in (('model', 27, 47), ('serial', 10, 20), ('firmware', 23, 27)):
                            if len(words) >= end:
                                decoded = b''.join(w.to_bytes(2, 'big') for w in words[start:end]).decode('ascii', errors='replace').strip(' \x00')
                                if decoded:
                                    node['ata_identity'][key] = fact(decoded, sources=identity['sources'])
                        if len(words) >= 77 and words[76] not in (0, 0xffff):
                            rates = [rate for bit, rate in [(1, 1.5), (2, 3), (3, 6)] if words[76] & (1 << bit)]
                            if rates:
                                node["max_rate"] = fact(int(max(rates) * 1e9), sources=identity["sources"])
                    except (ValueError, OverflowError):
                        pass

    nvme_owners, nvme_subsystems = {}, {}
    for record in by_kind["nvme"]:
        parent = nearest(record["path"], {"pci"})
        if parent == "system":
            parent = controller(record["path"])
        nvme_owners[record["name"]] = parent
        nvme_subsystems[record['name']] = value(attribute(record, 'subsysnqn'))
        nodes[parent]["nvme_observations"] = record

    def namespace_subsystem(record):
        nqn = value(attribute(record, 'subsysnqn'))
        if nqn:
            return nqn
        match = re.search(r'/nvme/(nvme\d+)(?:/|$)', record['path'])
        if match and nvme_subsystems.get(match[1]):
            return nvme_subsystems[match[1]]
        link = value(record['links'].get('nvme-subsystem', {}))
        for subsystem in by_kind['nvme_subsystem']:
            if record['path'].startswith(subsystem['path'] + '/') or link == subsystem['path']:
                return value(attribute(subsystem, 'subsysnqn'))
        # A head may link to a controller's subsystem.
        if link:
            for controller_record in by_kind['nvme']:
                if value(controller_record['links'].get('nvme-subsystem', {})) == link:
                    return value(attribute(controller_record, 'subsysnqn'))
        return None

    for record in by_kind["mmc_host"]:
        parent = controller(record["path"])
        if nodes[parent]["kind"] == "storage_controller":
            nodes[parent]["controller_type"] = "SD/MMC"
        rate = mmc_rate(attribute(record, "ios"))
        add("mmc_host", record["name"], record["path"], parent,
            current_rate=rate, max_rate=unavailable(), observations=record)
    for record in by_kind["mmc_card"]:
        parent = nearest(record["path"], {"mmc_host"})
        label = " ".join(filter(None, [record["name"], value(attribute(record, "type")), value(attribute(record, "name"))]))
        add("mmc_card", record["name"], record["path"], parent, label,
            current_rate=copy.deepcopy(nodes[parent]["current_rate"]), max_rate=unavailable(), observations=record)
    for record in sorted(by_kind["mtd"], key=lambda r: r['path']):
        path = record['path']
        parent = paths.get(path.rsplit('/', 1)[0])
        has_mtd_parent = parent is not None and nodes[parent]['kind'] == 'flash'
        mtd_partition = has_mtd_parent or value(attribute(record, 'offset'), '').isdecimal()
        peripheral = {}
        if '/spi_master/' in path:
            if not has_mtd_parent:
                parent = controller(path.split('/spi_master/', 1)[0])
                if nodes[parent]['kind'] == 'storage_controller':
                    nodes[parent]['controller_type'] = 'SPI'
            candidates = [(len(p), info) for p, info in capture['facts'].get('ancestors', {}).items()
                          if path.startswith(p + '/') and value(info.get('subsystem', {})) == 'bus/spi']
            if candidates:
                peripheral = max(candidates, key=lambda candidate: candidate[0])[1]
        elif not has_mtd_parent:
            parent = controller(path)
        add("flash", record["name"], path, parent,
            label=record["name"] + " " + value(attribute(record, "name"), ""),
            character_devices=[record["name"]],
            driver=driver({'links': peripheral}), observations=record, mtd_partition=mtd_partition)

    for kind, parent_kind in (('ubi_device', 'flash'), ('ubi_volume', 'ubi_device')):
        for record in by_kind[kind]:
            name, path = record['name'], record['path']
            parent = paths.get(path.rsplit('/', 1)[0])
            if parent is None or nodes[parent]['kind'] != parent_kind:
                continue
            volume_name = value(attribute(record, 'name'), '')
            add(kind, name, path, parent, label=f'{name} · {volume_name}' if volume_name else name,
                character_devices=[name], observations=record)

    for record in by_kind["block"]:
        attrs, name, path = record["attributes"], record["name"], record["path"]
        if value(attribute(record, "partition")) is not None or path.startswith("devices/virtual/block/"):
            continue
        if attribute(record, "partition")["status"] == "permission_denied":
            continue  # Cannot safely distinguish a software partition; report the denied source.
        parent = nearest(path)
        owner = nodes[parent]
        direct_child = path.rsplit("/", 1)[0] == owner["sysfs_path"]
        if owner["kind"] == "scsi_device":
            node = owner
        elif owner["kind"] == "flash" and direct_child:
            node = add('mtd_block', name, path, parent, observations=record)
        elif owner["kind"] == "ubi_volume" and direct_child:
            node = add('ubi_block', name, path, parent, observations=record)
        elif re.match(r"mmcblk\d+", name):
            parent = nearest(path, {"mmc_card"})
            area = "boot" if "boot" in name else "rpmb" if "rpmb" in name else "general_purpose" if "gp" in name else "user"
            node = add("mmc_area", name, path, parent, area_type=area,
                       card_type=mmc_card_type(nodes[parent]), observations=record)
        elif "nvme" in name and attribute(record, "nsid")["status"] == "known":
            match = re.search(r"/nvme/(nvme\d+)(?:/|$)", path)
            owner = nvme_owners.get(match[1], "system") if match else "system"
            node = add("nvme_namespace", name, path, owner, observations=record)
            node['subsystem'] = namespace_subsystem(record)
            if owner == "system":
                node["notes"] = "Native multipath ownership unresolved: no observed controller association."
        else:
            if parent == "system":
                parent = controller(path)
            kind = ('virtio_block' if re.search(r'/virtio[0-9]+/block/[^/]+$', path)
                    else 'block_device')
            node = add(kind, name, path, parent, observations=record,
                       current_rate=unavailable(), max_rate=unavailable())
        paths[path] = node["id"]
        node["block_devices"].append(name)
        node.setdefault("block_observations", []).append(record)
        sectors = value(number(attrs["size"]))
        node['capacity'] = (fact(int(sectors * 512), sources=attrs['size']['sources'])
                            if sectors is not None else copy.deepcopy(attrs['size']))
        if sectors is not None:
            node["size_bytes"] = int(sectors * 512)
        node["label"] += "  /dev/" + name + ": " + format_capacity(node["capacity"])

    # Merge only namespaces connected by observed subsystem/namespace evidence.
    # NSID alone never connects controllers in different subsystems.
    namespaces = [n for n in nodes.values() if n['kind'] == 'nvme_namespace']
    def namespace_ids(node):
        result = {}
        for field in ('uuid', 'nguid', 'eui'):
            ident = value(attribute(node['observations'], field), '').strip().lower()
            if ident and ident not in ('none', '(null)') and set(ident.replace('-', '')) != {'0'}:
                result[field] = ident
        return result

    def matches_namespace(left, right):
        if not left['subsystem'] or left['subsystem'] != right['subsystem']:
            return False
        a, b = namespace_ids(left), namespace_ids(right)
        common = a.keys() & b.keys()
        if any(a[key] != b[key] for key in common):
            return False
        return bool(common) or value(attribute(left['observations'], 'nsid')) == value(attribute(right['observations'], 'nsid'))

    clusters = []
    for node in sorted(namespaces, key=lambda n: (-len(namespace_ids(n)), natural(n['name']))):
        matches = [cluster for cluster in clusters if all(matches_namespace(node, peer) for peer in cluster)]
        if len(matches) == 1:
            matches[0].append(node)
        else:
            if len(matches) > 1:
                node['notes'] = 'Namespace identity is ambiguous between conflicting observed identifiers.'
            clusters.append([node])
    for cluster in clusters:
        cluster.sort(key=lambda n: (n['parent'] == 'system', natural(nodes[n['parent']].get('address', nodes[n['parent']]['name'])), natural(n['name'])))
        canonical = cluster[0]
        canonical['namespace_observations'] = [n['observations'] for n in cluster]
        canonical['aliases'] = [n['sysfs_path'] for n in cluster]
        owners = {canonical['parent']}
        for other in cluster[1:]:
            canonical['block_devices'].extend(other['block_devices'])
            canonical['block_observations'].extend(other.get('block_observations', []))
            alias_owner = canonical['id']
            if other['parent'] != 'system' and other['parent'] not in owners:
                reference = add('nvme_reference', other['name'], other['sysfs_path'], other['parent'],
                                label=other['label'], reference_to=canonical['id'],
                                observations=other['observations'], block_devices=list(other['block_devices']),
                                block_observations=list(other.get('block_observations', [])))
                reference['notes'] = 'Shared namespace; details reference the canonical namespace identity.'
                alias_owner = reference['id']
                owners.add(other['parent'])
            paths[other['sysfs_path']] = alias_owner
            del nodes[other['id']]
        if canonical['parent'] != 'system' and canonical.get('notes', '').startswith('Native multipath ownership unresolved'):
            canonical.pop('notes', None)
        canonical['label'] = canonical['name'] + ''.join('  /dev/' + name + ': ' + format_capacity(canonical['capacity'])
                                                       for name in canonical['block_devices'])
    for record in by_kind["mmc_rpmb"]:
        parent = nearest(record["path"], {"mmc_card"})
        add("mmc_area", record["name"], record["path"], parent, area_type="rpmb",
            character_devices=[record["name"]], card_type=mmc_card_type(nodes[parent]), observations=record)

    for record in sorted(by_kind['block'], key=lambda r: natural(r['name'])):
        if value(attribute(record, 'partition')) is None:
            continue
        parent = paths.get(record['path'].rsplit('/', 1)[0])
        if not parent:
            continue  # Software-backed partitions are attached in the dependency graph.
        add('partition', record['name'], record['path'], parent,
            observations=record, block_devices=[record['name']])

    for index, error in enumerate(capture['facts'].get('errors', [])):
        if error['status'] != 'permission_denied' or error.get('operation') != 'enumerate':
            continue
        source = next(iter(error['sources']), '')
        parent = nearest(source + '/child')
        for node in sorted(nodes.values(), key=lambda n: len(n.get('observations', {}).get('alias', '')), reverse=True):
            alias = node.get('observations', {}).get('alias')
            if alias and (source == alias or source.startswith(alias + '/')):
                parent = node['id']
                break
        add('unavailable_devices', 'Additional devices', source + '/denied-' + str(index), parent,
            label='Additional devices — Unavailable due to permission', availability=copy.deepcopy(error))

    # Retain real platform ancestry, excluding administrative directories.
    for node in list(nodes.values()):
        if not node['sysfs_path'].startswith('devices/platform/'):
            continue
        chain = sorted((p, data) for p, data in ancestors.items()
                       if node['sysfs_path'].startswith(p + '/')
                       and value(data.get('subsystem', {})) == 'bus/platform')
        for path, data in chain:
            if path in paths:
                continue
            name = path.rsplit('/', 1)[-1]
            parent_driver = driver({'links': data})
            add('platform_device', name, path,
                label=name + (' · ' + value(parent_driver) if value(parent_driver) else ''),
                driver=parent_driver, iommu_group=iommu(data))
    for node in nodes.values():
        old_parent = nodes.get(node['parent'])
        old_path = old_parent['sysfs_path'] if old_parent else ''
        candidates = [(len(path), paths[path]) for path, data in ancestors.items()
                      if path in paths and len(path) > len(old_path)
                      and node['sysfs_path'].startswith(path + '/')
                      and value(data.get('subsystem', {})) == 'bus/platform'
                      and (not old_path or path.startswith(old_path + '/'))]
        if candidates:
            node['parent'] = max(candidates)[1]

    for node in nodes.values():
        if node.get('root_hub') and node['max_rate']['status'] == 'known':
            parent = nodes[node['parent']]
            if (parent['kind'] in ('usb_controller', 'platform_device')
                    and node['max_rate']['value'] > value(parent['max_rate'], 0)):
                parent['max_rate'] = copy.deepcopy(node['max_rate'])

    # Parents are established before group inheritance, independently of enumeration order.
    ordered = []
    def visit(ident):
        ordered.append(nodes[ident])
        children = [n for n in nodes.values() if n["parent"] == ident]
        def order(node):
            if 'address' in node:
                return (0, tuple(int(part, 16) for part in re.split(r'[:.]', node['address'])))
            mmio = re.fullmatch(r'([0-9a-fA-F]+)\..+', node['name'])
            if (node['kind'].endswith('_controller') or node['kind'] == 'platform_device') and mmio:
                return (1, 0, int(mmio[1], 16), natural(node['name']))
            return (1, 1, 0, natural(node['name']))
        children.sort(key=order)
        for child in children:
            visit(child["id"])
    visit("system")
    edges = []
    for node in ordered[1:]:
        parent = nodes[node["parent"]]
        if node["kind"] not in ("pci", "pci_root") and node["iommu_group"]["status"] == "not_exposed":
            node["iommu_group"] = copy.deepcopy(parent["iommu_group"])
            if node['iommu_group']['status'] == 'known':
                node['iommu_group']['inherited_from'] = parent['id']
        edge = {"parent": parent["id"], "child": node["id"], "kind": "logical",
                "current_rate": unavailable("not_applicable"),
                "parent_max_rate": unavailable("not_applicable"), "device_max_rate": unavailable("not_applicable")}
        if parent["kind"] == node["kind"] == "pci":
            role = value(parent["pcie"]["port_type"])
            child_role = value(node["pcie"]["port_type"])
            if role == "upstream_port" and child_role == "downstream_port":
                edge["kind"] = "internal"
            elif role in ("root_port", "downstream_port"):
                edge["kind"] = "physical"
            else:
                edge["kind"] = "unresolved"
        elif node['kind'] == 'usb' and not node['root_hub']:
            edge["kind"] = "physical"
        elif (node['kind'] == 'flash' and not node.get('mtd_partition')
              and '/spi_master/' in node['sysfs_path']):
            edge['kind'] = 'physical'
        elif node["id"] in sata_ports or (parent["kind"], node["kind"]) == ("mmc_host", "mmc_card"):
            edge["kind"] = "physical"
        elif parent['kind'] == 'scsi_target' and node.get('transport') == 'SCSI':
            edge['kind'] = 'physical'
            node['current_rate'] = unavailable()
        elif node['kind'] in ('sas_port', 'sas_expander'):
            edge['kind'] = 'physical' if node['kind'] == 'sas_port' else 'unresolved'
        elif node['kind'] == 'wireless_ap':
            edge['kind'] = 'physical'
            edge.update(tx_rate=copy.deepcopy(node['radio_rates']['tx']), rx_rate=copy.deepcopy(node['radio_rates']['rx']))
        elif node['kind'] == 'display_sink':
            edge.update(kind='physical', display_mode=copy.deepcopy(parent['current_mode']))
        elif parent['kind'] == 'bluetooth_controller' and node['kind'] in ('input_event', 'bluetooth_audio'):
            edge['kind'] = 'physical'
        if edge["kind"] in ("physical", "unresolved"):
            edge.update(current_rate=copy.deepcopy(node["current_rate"]),
                        parent_max_rate=copy.deepcopy(sata_ports.get(node["id"], parent)["max_rate"]),
                        device_max_rate=copy.deepcopy(node["max_rate"]))
            if edge["kind"] == "unresolved":
                edge["current_rate"] = unavailable("unknown", node["current_rate"]["sources"])
                edge["parent_max_rate"] = unavailable("unknown", parent["max_rate"]["sources"])
            elif parent["kind"] == node["kind"] == "pci":
                left, right = value(parent["current_rate"]), value(node["current_rate"])
                differing = {field: {'parent': copy.deepcopy(parent['pcie'][field]),
                                     'device': copy.deepcopy(node['pcie'][field])}
                             for field in ('current_speed_gtps', 'current_width')
                             if value(parent['pcie'][field]) is not None and value(node['pcie'][field]) is not None
                             and value(parent['pcie'][field]) != value(node['pcie'][field])}
                if differing:
                    edge["inconsistent"] = {"parent": left, "device": right, 'readings': differing}
                    edge["current_rate"] = unavailable("unknown", parent["current_rate"]["sources"] + node["current_rate"]["sources"])
        edges.append(edge)
    shared_links = {}
    for edge in edges:
        child = nodes[edge['child']]
        if edge['kind'] == 'physical' and child['kind'] == 'pci':
            slot = child['address'].rsplit('.', 1)[0]
            shared_links.setdefault((edge['parent'], slot), []).append(edge)
    for (parent, slot), peers in shared_links.items():
        if len(peers) < 2:
            continue
        representative = min(peers, key=lambda e: int(nodes[e['child']]['address'].rsplit('.', 1)[1], 16))
        for edge in peers:
            edge['shared_link'] = parent + '/' + slot
            edge['shared_link_representative'] = representative['child']
            if edge is not representative:
                edge['kind'] = 'logical'
                for field in ('current_rate', 'parent_max_rate', 'device_max_rate'):
                    edge[field] = unavailable('not_applicable')
    children = {}
    for node in ordered:
        children.setdefault(node['parent'], []).append(node)
    for node in reversed(ordered):
        owned = children.get(node['id'], [])
        if node['kind'] == 'pci':
            node['functions'] = pci_functions(node, owned)
        elif node['kind'] == 'platform_device':
            functions = {}
            for child in owned:
                if child['kind'].endswith('_controller'):
                    functions.setdefault(device_type(child)[0], []).append(child['id'])
                elif child['kind'] == 'platform_device' and child.get('wrapper_role'):
                    functions.setdefault(child['wrapper_role'], []).append(child['id'])
            node['functions'] = functions
            if len(functions) == 1 and sum(map(len, functions.values())) == len(owned):
                node['wrapper_role'] = next(iter(functions))
    collection_errors = list(capture['facts'].get('errors', []))
    report = capture['facts'].get('lvm', unavailable())
    try:
        pvs = lvm_rows(report)
    except ValueError as exc:
        pvs = []
        collection_errors.append(unavailable('read_error', report['sources'], error=str(exc)))
    add_dependencies(capture, ordered, edges, records, pvs)
    retain_hardware_connections(ordered, edges)
    embed_partitions(ordered, edges)
    return {"summary": {"pci_domains": sorted({n["address"].split(":")[0] for n in ordered if n["kind"] == "pci_root"})},
            "nodes": ordered, "edges": edges, "capture": {k: v for k, v in capture.items() if k != "facts"},
            "collection_errors": collection_errors}


def retain_hardware_connections(nodes, edges):
    annotations = {n['id'] for n in nodes if n['kind'] in ('system', 'unavailable_devices')}
    reachable = {n['id'] for n in nodes
                 if n['id'] not in annotations and n['kind'] != 'pci_root'
                 and not n.get('software') and not n.get('unconnected')
                 and n['sysfs_path'] and not n['sysfs_path'].startswith('devices/virtual/')}
    neighbors = {}
    for edge in edges:
        parent, child = edge['parent'], edge['child']
        if parent not in annotations and child not in annotations:
            neighbors.setdefault(parent, []).append(child)
            neighbors.setdefault(child, []).append(parent)
    pending = list(reachable)
    while pending:
        for peer in neighbors.get(pending.pop(), ()):
            if peer not in reachable:
                reachable.add(peer)
                pending.append(peer)
    reachable.update(annotations)
    nodes[:] = [node for node in nodes if node['id'] in reachable]
    edges[:] = [edge for edge in edges if edge['parent'] in reachable and edge['child'] in reachable]


def add_dependencies(capture, nodes, edges, records, pvs):
    """Build shared provider-to-consumer nodes without inventing hardware parents."""
    blocks = {r['path']: r for r in records if r['kind'] == 'block'}
    nets = {r['path']: r for r in records if r['kind'] == 'net'}
    hardware_blocks = {name: n['id'] for n in nodes for name in n['block_devices']}
    hardware_nets = {n['sysfs_path']: n['id'] for n in nodes if n['kind'] == 'network_interface'}
    created, pairs, expanding = {}, set(), set()

    def add(ident, kind, name, record=None, description=''):
        if ident not in created:
            node = dict(id=ident, kind=kind, name=name, label=name + (' · ' + description if description else ''),
                        parent=None, software=True, sysfs_path=record['path'] if record else '',
                        iommu_group=unavailable('not_applicable'), current_rate=unavailable('not_applicable'),
                        max_rate=unavailable('not_applicable'), block_devices=[], character_devices=[],
                        observations=record or {})
            if record and record.get('kind') == 'block' and kind not in ('physical_volume', 'partition'):
                node['block_observations'] = [record]
            created[ident] = node
            nodes.append(node)
        return ident

    def connect(provider, consumer, role=None):
        if not provider or provider == consumer or (provider, consumer) in pairs:
            return
        pending, seen = [consumer], set()
        while pending:
            item = pending.pop()
            if item == provider:
                created.get(consumer, {}).setdefault('notes', 'Cyclic dependency observations omitted.')
                return
            if item not in seen:
                seen.add(item)
                pending.extend(b for a, b in pairs if a == item)
        pairs.add((provider, consumer))
        edges.append(dict(parent=provider, child=consumer, kind='dependency',
                          current_rate=unavailable('not_applicable'), parent_max_rate=unavailable('not_applicable'),
                          device_max_rate=unavailable('not_applicable')))
        if role:
            edges[-1]['role'] = role

    report = capture['facts'].get('lvm', unavailable())
    groups, pv_nodes = {}, {}
    for row in pvs:
        if not row.get('vg_uuid') or not row.get('pv_uuid'):
            continue
        observed = value(report['devices'].get(row['pv_name'], {}))
        row['dev'] = ''
        if observed and stat.S_ISBLK(observed['st_mode']):
            device = observed['st_rdev']
            row['dev'] = f'{os.major(device)}:{os.minor(device)}'
        vg = row['vg_uuid'].replace('-', '')
        groups[vg] = add('vg:' + row['vg_uuid'], 'volume_group', row['vg_name'])
        created[groups[vg]].setdefault('lvm_pvs', []).append(copy.deepcopy(row))
        if row.get('dev'):
            pv_nodes[row['dev']] = (row, groups[vg])
    reported_groups = set(groups)
    lvm_mappings, vg_names, lv_paths = {}, {}, {}
    thin_pools, missing = {}, set()
    lv_layers = ('', 'pool', 'tpool')
    reserved = re.compile(r'_(?:cdata|cmeta|corig|imeta|iorig|mimage|mlog|pmspare|rimage|rmeta|tdata|tmeta|vdata|vorigin|wcorig)')
    dm_component = r'(?:[a-zA-Z0-9+._]|--)+'
    dm_name_pattern = re.compile(f'({dm_component})-({dm_component})')
    for path, record in blocks.items():
        uuid = value(attribute(record, 'dm/uuid'), '')
        match = re.fullmatch(r'LVM-([A-Za-z0-9]{32})([A-Za-z0-9]{32})(?:-(.+))?', uuid)
        if not match:
            continue
        vg, lv, layer = match.groups(default='')
        dm_name = value(attribute(record, 'dm/name'), '')
        base_name = dm_name
        components = dm_name_pattern.fullmatch(base_name)
        if not components and layer:
            base_name = remove_suffix(dm_name, '-' + layer)
            components = dm_name_pattern.fullmatch(base_name)
        vg_name, lv_name = (tuple(part.replace('--', '-') for part in components.groups())
                            if components else ('', ''))
        if vg_name:
            vg_names.setdefault(vg, (vg_name, attribute(record, 'dm/name')))
        lvm_mappings[path] = (vg, lv)
        if layer == 'tpool':
            thin_pools[vg, lv] = path
        if re.fullmatch(r'missing_[0-9]+_[0-9]+', layer):
            missing.add(path)
        if layer in lv_layers and not reserved.search(lv_name):
            rank = lv_layers.index(layer)
            if (rank, path) < lv_paths.get((vg, lv), (len(lv_layers), '')):
                lv_paths[vg, lv] = (rank, path)

    lvm_nodes = {}
    for path, (vg, lv) in lvm_mappings.items():
        record = blocks[path]
        if vg not in groups:
            group_name, name_source = vg_names.get(vg, ('Unknown VG', attribute(record, 'dm/name')))
            groups[vg] = add('vg:' + vg, 'volume_group', group_name)
            created[groups[vg]]['lvm_vg'] = {'vg_uuid': vg, 'name_source': name_source}
        visible = lv_paths.get((vg, lv), (None, None))[1] == path
        name = value(attribute(record, 'dm/name')) or record['name']
        ident = 'lv:' + vg + lv if visible else 'stack:' + path
        lvm_nodes[path] = add(ident, 'logical_volume' if visible else 'mapped_block', name, record)
        if path in missing:
            created[ident]['missing_extent'] = True
        if visible and (vg, lv) in thin_pools:
            created[ident]['thin_pool'] = True

    thin_pool_providers = {path: lvm_nodes[lv_paths[identity][1]]
                           for identity, path in thin_pools.items() if identity in lv_paths}

    def is_bcache(record):
        return (record['path'].startswith('devices/virtual/block/')
                and value(record['links'].get('bcache/dev', {})) == record['path'])

    def block(path):
        record = blocks.get(path)
        if not record:
            return None
        if path in lvm_nodes:
            return lvm_nodes[path]
        if record['name'] in hardware_blocks:
            return hardware_blocks[record['name']]
        ident = 'stack:' + path
        if path in expanding:
            return ident
        level = value(attribute(record, 'md/level'))
        partition = value(attribute(record, 'partition'))
        kind = ('bcache_device' if is_bcache(record) else 'raid_array' if level else 'partition' if partition else
                'mapped_block' if 'dm/name' in record['attributes'] else 'software_block')
        if (kind == 'software_block' and path.startswith('devices/virtual/block/')
                and re.fullmatch(r'1:[0-9]+', value(attribute(record, 'dev'), ''))):
            kind = 'ram_disk'
        add(ident, kind, value(attribute(record, 'dm/name')) or record['name'], record)
        expanding.add(path)
        if partition:
            connect(block(path.rsplit('/', 1)[0]), ident)
        for key, item in record['links'].items():
            if key.startswith('slave:'):
                slave_path = value(item)
                slave = blocks.get(slave_path, {})
                role = None
                if kind == 'bcache_device' and slave:
                    if value(slave['links'].get('bcache/dev', {})) == path:
                        role = 'backing'
                    elif (value(record['links'].get('bcache/cache', {})) is not None
                          and value(slave['links'].get('bcache/set', {})) == value(record['links']['bcache/cache'])):
                        role = 'cache'
                connect(thin_pool_providers.get(slave_path) or block(slave_path), ident, role)
        expanding.remove(path)
        return ident

    for path, record in sorted(blocks.items()):
        if (is_bcache(record) or value(attribute(record, 'md/level')) or 'dm/name' in record['attributes']
                or value(attribute(record, 'partition'))):
            block(path)
        pv = pv_nodes.get(value(attribute(record, 'dev')))
        if pv:
            row, vg = pv
            ident = add('pv:' + row['pv_uuid'], 'physical_volume', record['name'], record)
            created[ident]['lvm_pv'] = copy.deepcopy(row)
            connect(block(path), ident)
            connect(ident, vg)

    blocks_by_dev = {value(attribute(record, 'dev')): record for record in blocks.values()
                     if value(attribute(record, 'dev'))}
    for vg in reported_groups:
        group = created[groups[vg]]
        members = [blocks_by_dev.get(row.get('dev'), {}) for row in group['lvm_pvs']]
        sizes = {logical_sector_size(record) for record in members}
        if len(sizes) == 1 and None not in sizes:
            group['logical_sector_size'] = fact(next(iter(sizes)), sources=sorted({
                source for record in members
                for source in attribute(record, 'queue/logical_block_size').get('sources', [])}))

    for path, ident in sorted(lvm_nodes.items()):
        vg, lv = lvm_mappings[path]
        same_vg_slave = external_slave = False
        for key, item in blocks[path]['links'].items():
            slave = value(item)
            if not key.startswith('slave:') or slave not in blocks:
                continue
            if slave in lvm_nodes:
                slave_vg, slave_lv = lvm_mappings[slave]
                provider = lvm_nodes[slave]
                if (slave_vg, slave_lv) != (vg, lv):
                    provider = thin_pool_providers.get(slave, provider)
                connect(provider, ident)
                same_vg_slave |= slave_vg == vg
            else:
                external_slave = True
        if path in missing or not same_vg_slave or external_slave:
            connect(groups[vg], ident)

    def net(path):
        if path in hardware_nets:
            return hardware_nets[path]
        record = nets.get(path)
        if not record:
            return None
        ident = add('net-stack:' + path, 'software_network', record['name'], record)
        node = created[ident]
        node['label'], node['current_rate'] = network_link_summary(record)
        return ident

    relations = set()
    for path, record in sorted(nets.items()):
        master = value(record['links'].get('master', {}))
        if master in nets:
            relations.add((path, master))
        if value(attribute(record, 'net_kind')) == 'vlan':
            for key, item in record['links'].items():
                if key.startswith('lower_') and value(item) in nets:
                    relations.add((value(item), path))
    for provider, consumer in sorted(relations):
        connect(net(provider), net(consumer))

    by_id = {n['id']: n for n in nodes}
    incoming = {}
    for edge in edges:
        incoming.setdefault(edge['child'], []).append(edge['parent'])
    domains = {}

    def origins(ident):
        if ident not in domains:
            node = by_id[ident]
            if node['kind'] == 'pci_root':
                domains[ident] = {ident}
            elif node.get('software'):
                domains[ident] = set().union(*(origins(p) for p in incoming.get(ident, []))) or {None}
            else:
                domains[ident] = origins(node['parent']) if node['parent'] else {None}
        return domains[ident]

    for ident, node in created.items():
        roots = origins(ident)
        node['pci_domain'] = fact(next(iter(roots))) if len(roots) == 1 and None not in roots else unavailable('not_applicable')
        node['provider_domains'] = sorted(r for r in roots if r is not None)


def embed_partitions(nodes, edges):
    by_id = {n['id']: n for n in nodes}
    for node in nodes:
        if node['kind'] != 'partition':
            continue
        incoming = [e for e in edges if e['child'] == node['id']]
        if len(incoming) != 1:
            continue
        edge = incoming[0]
        parent = by_id[edge['parent']]
        node['embedded_in'] = parent['id']
        node['parent'] = parent['id']
        block_name = node['observations']['path'].rsplit('/', 2)[-2]
        node['partition_suffix'] = remove_prefix(node['name'], block_name)
        parent.setdefault('partition_rows', []).append({
            'id': node['id'], 'text': partition_line(node),
            'has_dependents': any(e['kind'] == 'dependency' and e['parent'] == node['id'] for e in edges)})
        edge['kind'] = 'containment'
    for edge in edges:
        if by_id[edge['parent']].get('embedded_in'):
            edge['parent_container'] = by_id[edge['parent']]['embedded_in']
    for node in nodes:
        if 'partition_rows' in node:
            node['partition_rows'].sort(key=lambda row: natural(by_id[row['id']]['name']))


def place_partition_rows(node, positions, retained=None, collapsed=()):
    if node['id'] not in positions or (retained is None and node['id'] in collapsed):
        return []
    parent = positions[node['id']]
    rows = [row for row in node.get('partition_rows', []) if retained is None or row['id'] in retained]
    offset = parent['height'] - 4 - len(rows) * PARTITION_PITCH
    placed = []
    for index, row in enumerate(rows):
        positions[row['id']] = dict(x=parent['x'] + 10, y=parent['y'] + offset + index * PARTITION_PITCH,
                                    width=parent['width'] - 20, height=PARTITION_HEIGHT)
        placed.append(row['id'])
    return placed


PV_CLEARANCE = 32


def orphan_anchors(ident, incoming, outgoing, nodes, positions):
    consumers = outgoing.get(ident, [])
    anchors = {peer for child in consumers for peer in incoming[child] if peer in positions}
    for pv in consumers:
        if nodes[pv]['kind'] != 'physical_volume':
            continue
        for vg in outgoing.get(pv, []):
            for peer in incoming[vg]:
                if peer == pv or nodes[peer]['kind'] != 'physical_volume':
                    continue
                for block in incoming.get(peer, []):
                    if block in positions:
                        anchors.add(nodes[block].get('embedded_in', block))
    return sorted(anchors)


def dependency_positions(nodes, edges, positions, heights, margin, width, gap, row_gap,
                         retained=None, collapsed=(), titles=()):
    incoming, outgoing = {}, {}
    for edge in edges:
        if edge['kind'] == 'dependency':
            incoming.setdefault(edge['child'], []).append(edge['parent'])
            outgoing.setdefault(edge['parent'], []).append(edge['child'])
    by_id = {n['id']: n for n in nodes}
    pending = {n['id']: n for n in nodes if n.get('software') and not n.get('embedded_in')
               and (retained is None or n['id'] in retained)}
    while pending:
        ready = sorted(ident for ident in pending
                       if all(by_id[p].get('embedded_in', p) not in pending for p in incoming.get(ident, [])))
        if not ready:
            break
        layer = []
        for ident in ready:
            parents = incoming.get(ident, [])
            visible = [p for p in parents if p in positions
                       and (retained is not None or p not in collapsed)]
            if parents and not visible:
                continue
            if not parents:
                visible = orphan_anchors(ident, incoming, outgoing, by_id, positions)
            x = (max([margin - gap] + [positions[p]['x'] + positions[p]['width'] for p in visible]) + gap
                 if parents else max([margin] + [positions[p]['x'] for p in visible]))
            if parents and pending[ident]['kind'] == 'physical_volume':
                blocks = [positions[by_id[p].get('embedded_in', p)] for p in visible]
                x = max([margin] + [p['x'] + max(width + gap, p['width'] + PV_CLEARANCE) for p in blocks])
            target = (sum(positions[p]['y'] + positions[p]['height'] / 2 for p in visible)
                      / len(visible) - heights[ident] / 2) if visible else margin
            layer.append((target, ident, x))
        families = {}
        for _, ident, x in layer:
            providers = tuple(sorted(incoming.get(ident, []))) or (ident,)
            families.setdefault((x, providers), []).append(ident)
        for target, ident, x in sorted(layer):
            height = heights[ident]
            node_width = device_width(pending[ident])
            obstacles = [p for p in list(positions.values()) + list(titles)
                         if p['x'] < x + node_width + 10 and p['x'] + p['width'] + 10 > x]
            candidates = [max(margin, target)]
            for p in obstacles:
                candidates.extend([max(margin, p['y'] - height - row_gap), p['y'] + p['height'] + row_gap])
            free = [y for y in candidates if all(y + height + 10 <= p['y']
                    or p['y'] + p['height'] + 10 <= y for p in obstacles)]
            y = min(free, key=lambda y: (abs(y - target), y))
            positions[ident] = dict(x=x, y=y, width=node_width, height=height)
        anchors = {ident: target + heights[ident] / 2 for target, ident, _ in layer}
        for family in families.values():
            if len(family) == 1:
                place_partition_rows(pending[family[0]], positions, retained, collapsed)
                continue
            ordered = sorted(family, key=lambda ident: (natural(pending[ident]['name']),
                             natural(pending[ident].get('observations', {}).get('name', '')), ident))
            offsets, total = {}, -row_gap
            for ident in ordered:
                offsets[ident] = total + row_gap
                total += heights[ident] + row_gap
            target = max(margin, sum(anchors[i] for i in ordered) / len(ordered) - total / 2)
            obstacles = [p for ident, p in positions.items() if ident not in family] + list(titles)
            intervals = []
            for ident in ordered:
                p, offset = positions[ident], offsets[ident]
                for box in obstacles:
                    if box['x'] < p['x'] + p['width'] + 10 and box['x'] + box['width'] + 10 > p['x']:
                        intervals.append((box['y'] - offset - p['height'] - 10,
                                          box['y'] + box['height'] + 10 - offset))
            merged = []
            for low, high in sorted(intervals):
                if merged and low < merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
                else:
                    merged.append((low, high))
            top = target
            for low, high in merged:
                if low < top < high:
                    top = min([high] + ([low] if low >= margin else []), key=lambda y: (abs(y - target), y))
                    break
            for ident in ordered:
                positions[ident]['y'] = top + offsets[ident]
                place_partition_rows(pending[ident], positions, retained, collapsed)
        for ident in ready:
            del pending[ident]


def permission_sources(view):
    found = set()
    def inspect(obj):
        if isinstance(obj, dict):
            if obj.get("status") == "permission_denied":
                found.update(obj.get("sources", []))
            for k, child in obj.items():
                inspect(child)
        elif isinstance(obj, list):
            for child in obj:
                inspect(child)
    inspect(view)
    return sorted(found)


def log_diagnostics(view, details="HTML"):
    if view["capture"]["effective_uid"] != 0:
        LOGGER.warning(ROOTLESS_WARNING)
    sources = permission_sources(view)
    if sources:
        LOGGER.warning("%s source(s) unavailable due to permission; see %s details.", len(sources), details)
    errors = [e for e in view.get("collection_errors", []) if e["status"] not in ("permission_denied", "not_exposed")]
    if errors:
        LOGGER.warning("%s optional kernel read(s) failed; see %s details.", len(errors), details)


def format_rate(item):
    n = value(item)
    if n is None:
        return STATUS_TEXT.get(item["status"], "Unknown")
    for scale, unit in ((1e12, "Tb/s"), (1e9, "Gb/s"), (1e6, "Mb/s"), (1e3, "kb/s")):
        if n >= scale:
            return f"{n / scale:g} {unit}"
    return f"{n:g} b/s"


def speed_color(item):
    rate = value(item)
    if rate is None or rate <= 0:
        return "#888"
    proportion = min(1, max(0, (math.log10(rate) - 6) / 6))
    return f"hsl({260 * proportion:.1f},70%,30%)"


def native_rate(node, maximum=False):
    rate = node["max_rate" if maximum else "current_rate"]
    pcie = node.get("pcie")
    text = format_rate(rate)
    if pcie:
        speed = value(pcie["maximum_speed_gtps" if maximum else "current_speed_gtps"])
        width = value(pcie["maximum_width" if maximum else "current_width"])
        if speed is not None and width is not None:
            return f"{speed:g} GT/s ×{width} ({text})"
        if width is not None:
            return f"{text} (×{width} known)"
    return text


def omit_title_id(label, title):
    if title and re.match(re.escape(title) + r'(?=$|\s|[·|])', label):
        return label[len(title):].lstrip(' \t\n·|:–—-')
    return label


def format_capacity(capacity, *, unit_separator=' '):
    if capacity['status'] != 'known':
        return STATUS_TEXT.get(capacity['status'], 'Unknown')
    size = capacity['value']
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'):
        if size < 1024 or unit == 'PiB':
            break
        size /= 1024
    return f'{size:.2f}{unit_separator}{unit}'


def identification_rows(node):
    def text(item):
        return str(value(item)) if item.get('status') == 'known' else STATUS_TEXT.get(item.get('status'), 'Unknown')

    def field(record, key):
        return text(attribute(record, key))

    rows = []
    record = node.get('observations', {})
    kind = node['kind']
    if kind in ('flash', 'ubi_device', 'ubi_volume'):
        rows.extend(flash_rows(node))
    if 'dual_role' in node:
        rows.append('Dual role: ' + text(node['dual_role']))
    if node.get('software') or node['kind'] == 'partition':
        if node['kind'] == 'partition':
            offset, count = block_quantity(record, 'start')
            rows.append('Start: ' + offset + ' (sector ' + count + ')')
        size = value(attribute(record, 'size'), '')
        if node['kind'] not in ('physical_volume', 'volume_group') and size.isdecimal():
            rows.append('Size: ' + format_capacity(fact(int(size) * 512)))
        rows.extend(lvm_capacity_rows(node))
        fields = [('md/array_state', 'State'), ('md/raid_disks', 'Members'), ('md/degraded', 'Degraded')] if node['kind'] == 'raid_array' else []
        if node['kind'] == 'bcache_device':
            mode = attribute(record, 'bcache/cache_mode')
            selected = re.search(r'\[([^]\n]+)\]', value(mode, ''))
            rows.append('Mode: ' + (selected[1] if selected else text(mode)))
            fields = [('bcache/state', 'State'), ('bcache/running', 'Running'), ('bcache/dirty_data', 'Dirty data')]
        if node['kind'] == 'software_network':
            net_kind = value(attribute(record, 'net_kind'))
            fields = [('address', 'MAC')]
            if net_kind == 'veth':
                fields = []
                rows.extend([label + ': ' + value(attribute(record, key), 'Unknown') for key, label in
                             [('address', 'MAC'), ('peer_address', 'Peer')]])
            if net_kind == 'bond':
                item = attribute(record, 'bond_mode')
                mode = value(item)
                names = ['balance-rr', 'active-backup', 'balance-xor', 'broadcast',
                         '802.3ad', 'balance-tlb', 'balance-alb']
                if mode is not None and mode.isdecimal() and int(mode) < len(names):
                    mode = names[int(mode)] + ' (' + mode + ')'
                rows.append('Mode: ' + (mode if mode is not None else text(item)))
            elif net_kind == 'vlan':
                rows.append('VLAN ID: ' + field(record, 'vlan_id'))
        for key, title in fields:
            item = attribute(record, key)
            if item['status'] != 'not_exposed':
                content = text(item)
                if key == 'bcache/running':
                    content = {'0': 'No', '1': 'Yes'}.get(value(item), content)
                rows.append(title + ': ' + content)
    if node['kind'] == 'pci':
        rows.append('Max: ' + native_rate(node, True))
    if node.get('root_hub') or (node['kind'] in ('usb_controller', 'platform_device')
                                and node['max_rate']['status'] == 'known'):
        rows.append('Max: ' + format_rate(node['max_rate']))
    if node['kind'] in ('sas_phy', 'sas_port'):
        rows.extend(['Current: ' + format_rate(node['current_rate']), 'Max: ' + format_rate(node['max_rate'])])
    if node['kind'] == 'usb':
        rows.extend(['ID: ' + field(record, 'idVendor') + ':' + field(record, 'idProduct'),
                     'Serial: ' + field(record, 'serial')])
    if node['kind'] == 'network_interface':
        rows.append('MAC: ' + field(record, 'address'))
    if node['kind'] in ('network_interface', 'software_network'):
        current = value(attribute(record, 'address'))
        permanent = value(attribute(record, 'permanent_address'))
        if current and permanent and current.lower() != permanent.lower():
            rows.append('Permanent MAC: ' + permanent)
    if node['kind'] == 'software_network' and value(attribute(record, 'net_kind')) == 'bridge':
        item = attribute(record, 'bridge_vlan_filtering')
        filtering = {'0': 'Disabled', '1': 'Enabled'}.get(value(item), text(item))
        rows.append('VLAN filtering: ' + filtering)
    if node['kind'] == 'network_interface' and node.get('wlan'):
        for side in ('tx', 'rx'):
            rows.append('HE max ' + side.upper() + ': ' + format_rate(node['radio_maxima'][side]))
    if node['kind'] == 'bluetooth_controller':
        item = attribute(record, 'Address')
        if item['status'] != 'not_exposed':
            rows.append('Address: ' + text(item))
    if node['kind'] == 'bluetooth_audio':
        remote = attribute(node['device_observations'], 'Address')
        if remote['status'] != 'not_exposed':
            rows.append('Physical: ' + text(remote))
        for key, label in (('State', 'State'), ('Codec', 'Codec')):
            item = attribute(record, key)
            codec = text(item)
            if key == 'Codec' and value(item) == 0 and value(attribute(record, 'UUID'), '').lower() in (
                    '0000110a-0000-1000-8000-00805f9b34fb', '0000110b-0000-1000-8000-00805f9b34fb'):
                codec = 'SBC'
            rows.append(label + ': ' + codec)
    if 'io_direction' in node and node['io_direction']['status'] != 'known':
        rows.append('Direction: ' + text(node['io_direction']))
    if node['kind'] == 'video_io':
        for item in node['configured_formats']:
            label = 'Configured' + (' ' + item['direction'] if len(node['configured_formats']) > 1 and 'direction' in item else '')
            rows.append(label + ': ' + text(item))
    if node['kind'] == 'display_output':
        item = attribute(record, 'dpms')
        if item['status'] != 'not_exposed':
            rows.append('Display Power Management Signaling: ' + text(item))
    if node['kind'] in ('video_io', 'audio_pcm'):
        item = attribute(record, 'dev')
        if item['status'] != 'not_exposed':
            rows.append('Device: ' + text(item))
    if node['kind'] == 'input_event':
        for key, label in [('phys', 'Physical'), ('uniq', 'Unique'), ('dev', 'Device')]:
            item = attribute(record, key)
            if item['status'] != 'not_exposed':
                rows.append(label + ': ' + text(item))
    if 'ata_identity' in node:
        identity = node['ata_identity']
        model = value(identity['model'])
        if model and model != value(attribute(record, 'model')):
            rows.append('Model: ' + model)
        rows.extend(['Serial: ' + text(identity['serial']), 'FW: ' + text(identity['firmware'])])
    if 'nvme_observations' in node:
        record = node['nvme_observations']
        rows.append('Model: ' + field(record, 'model'))
        rows.extend(['Serial: ' + field(record, 'serial'), 'FW: ' + field(record, 'firmware_rev')])
    return rows


def flash_rows(node):
    kind = node['kind']
    record = node['observations']

    def field(key):
        return value(attribute(record, key))

    def size(raw):
        if not str(raw).isdecimal():
            return None
        byte_count = int(raw)
        return f'{format_capacity(fact(byte_count))} ({byte_count:#x})'

    if kind == 'flash':
        if node.get('mtd_partition'):
            fields = [('Size', size(field('size'))), ('Offset', size(field('offset')))]
        else:
            fields = [('Size', size(field('size'))), ('Eraseblock', size(field('erasesize'))),
                      ('Minimum I/O', size(field('writesize')))]
    elif kind == 'ubi_device':
        fields = [('Eraseblock', size(field('eraseblock_size'))),
                  ('E.Blocks good', field('total_eraseblocks')),
                  ('E.Blocks available', field('avail_eraseblocks')),
                  ('E.Blocks bad', field('bad_peb_count')),
                  ('E.Blocks reserve', field('reserved_for_bad')),
                  ('Read only', {'0': 'no', '1': 'yes'}.get(field('ro_mode')))]
    else:
        fields = []
        reserved = value(attribute(record, 'reserved_ebs'), '')
        usable_size = value(attribute(record, 'usable_eb_size'), '')
        if reserved.isdecimal() and usable_size.isdecimal():
            capacity = int(reserved) * int(usable_size)
            fields.append(('Size', size(capacity)))
        if field('type') == 'static':
            fields.append(('Used', size(field('data_bytes'))))
        if field('corrupted') == '1':
            fields.append(('State', 'Corrupted'))
        if field('upd_marker') == '1':
            fields.append(('Update', 'Unfinished'))
    return [label + ': ' + content for label, content in fields if content is not None]


def node_title(node):
    if node['kind'] == 'display_sink':
        return node['title']
    if node['kind'] == 'display_output':
        return re.sub(r'^card\d+-', '', node['name'])
    if node['kind'] == 'audio_pcm':
        match = re.fullmatch(r'pcmC(\d+)D(\d+)[pc]', node['name'])
        if match:
            return match[1] + ':' + match[2]
    if node['kind'] in ('audio_card', 'video_io'):
        return re.sub(r'^(?:card|video)', '', node['name'])
    if node['kind'] == 'input_event':
        match = re.fullmatch(r'event(\d+)', node['name'])
        if match:
            return match[1]
    return node.get('address', node['name'])


def logical_sector_size(record):
    raw = value(attribute(record, 'queue/logical_block_size'), '')
    return int(raw) if raw.isdecimal() and int(raw) > 0 else None


def block_quantity(record, key, *, compact=False):
    raw = value(attribute(record, key), '')
    if not raw.isdecimal():
        status = attribute(record, key)['status']
        display = STATUS_TEXT.get(status, 'Unknown')
        return (display.replace(' ', '-') if compact else display), 'Unknown'
    size = int(raw) * 512  # The kernel ABI uses fixed 512-byte accounting units.
    sector = logical_sector_size(record)
    count = str(size // sector) if sector and size % sector == 0 else 'Unknown'
    return format_capacity(fact(size), unit_separator='' if compact else ' '), count


def block_device_suffix(record):
    dev = value(attribute(record, 'dev'), '')
    fields = dev.split(':') if re.fullmatch(r'[0-9]+:[0-9]+', dev) else []
    for key in ('udev/ID_FS_TYPE', 'blkid/TYPE'):
        signature = value(attribute(record, key), '')
        if signature.lower() != 'unknown' and re.fullmatch(r'[A-Za-z0-9_+.-]+', signature):
            fields.append(signature)
            break
    return '(' + ','.join(fields) + ')' if fields else ''


def block_capacity_line(record):
    size, count = block_quantity(record, 'size', compact=True)
    sector = logical_sector_size(record)
    sector_text = str(sector) if sector else 'Unknown'
    name = record['name'] + block_device_suffix(record)
    return f'/dev/{name}: {size}={count}*{sector_text}'


def partition_line(node):
    record = node['observations']
    size, count = block_quantity(record, 'size', compact=True)
    offset, start = block_quantity(record, 'start', compact=True)
    suffix = node.get('partition_suffix', node['name']) + block_device_suffix(record)
    return f'{suffix}: {size}/{count}@{offset}/{start}'


def lvm_capacity_rows(node):
    kind = node['kind']
    if kind not in ('physical_volume', 'volume_group'):
        return []
    report = (node.get('lvm_pv', {}) if kind == 'physical_volume'
              else next(iter(node.get('lvm_pvs', [])), {}))
    prefix = 'pv_' if kind == 'physical_volume' else 'vg_'
    sector = (logical_sector_size(node.get('observations', {})) if kind == 'physical_volume'
              else value(node.get('logical_sector_size', {})))
    rows = []
    for key, title in [('size', 'Size'), ('free', 'Free')]:
        raw = report.get(prefix + key, '').strip()
        content = 'Unknown'
        if re.fullmatch(r'[0-9]+(?:\.0+)?', raw):
            size = int(raw.split('.')[0])
            content = format_capacity(fact(size))
            if sector and size % sector == 0:
                content += ' = ' + str(size // sector) + ' * ' + str(sector)
        rows.append(title + ': ' + content)
    return rows


DM_TABLE_CHAR_WIDTH = 6
PARTITION_HEIGHT = 22
PARTITION_PITCH = PARTITION_HEIGHT + 4
LIST_PREFIX = '• '
LIST_ROW_KINDS = {'dm-table', 'display-mode', 'bridge-vlan'}


def dm_table_lines(node):
    table = value(attribute(node.get('observations', {}), 'dm/table'), '')
    wrapper = textwrap.TextWrapper(width=76, initial_indent=LIST_PREFIX, subsequent_indent='  ',
                                   break_on_hyphens=False)
    return [line for row in table.splitlines() for line in wrapper.wrap(row)]


def partition_text_width(text):
    # Approximate advances for the diagram's 10px proportional font.
    width = 0
    for char in text:
        if char in ' .,:;!|ilI/frtj':
            width += 3.5
        elif char in '@%&MWmw' or not char.isascii():
            width += 9.5
        elif char.isdigit():
            width += 6.4
        else:
            width += 5.8
    return width


def device_width(node):
    widths = [math.ceil(partition_text_width(row['text']) + (52 if row.get('has_dependents') else 32))
              for row in node.get('partition_rows', [])]
    widths.extend(math.ceil(len(block_capacity_line(r)) * 5.6 + 32)
                  for r in node.get('block_observations', []))
    widths.extend(math.ceil(len(row) * 5.6 + 32) for row in lvm_capacity_rows(node))
    widths.extend(len(line) * DM_TABLE_CHAR_WIDTH + 28 for line in dm_table_lines(node))
    return max([CARD_WIDTH] + widths)


def device_content(node, show_list=True):
    if node['kind'] == 'display_sink':
        if node.get('unconnected'):
            return {'rows': [], 'height': 38}
        modes = value(node['advertised_modes'], [])
        if modes and not show_list:
            return {'rows': [], 'height': 38}
        rows = [{'kind': 'display-mode', 'text': LIST_PREFIX + mode, 'y': 38 + index * 14}
                for index, mode in enumerate(modes)]
        if not rows:
            rows.append({'kind': 'device-identification', 'text': 'Unknown', 'y': 38})
        return {'rows': rows, 'height': rows[-1]['y'] + 13}
    if node.get('embedded_in'):
        return {'rows': [{'kind': 'partition-summary', 'text': partition_line(node), 'y': 15}],
                'height': PARTITION_HEIGHT}
    title = node.get('address', node['name'])
    parts = node['label'].split('  /dev/')
    summary = omit_title_id(parts[0], title)
    rows, y = [], 38
    for line in textwrap.wrap(summary, width=40):
        rows.append({'kind': 'summary', 'text': line, 'y': y})
        y += 15
    if node.get('block_observations'):
        for record in node['block_observations']:
            rows.append({'kind': 'block-summary', 'text': block_capacity_line(record), 'y': y})
            y += 16
    elif len(parts) > 1:
        rows.append({'kind': 'block-summary', 'text': ' · '.join('/dev/' + part for part in parts[1:]), 'y': y})
        y += 14
    for line in dm_table_lines(node) if show_list else ():
        rows.append({'kind': 'dm-table', 'text': line, 'y': y})
        y += 14
    for detail in identification_rows(node):
        if node.get('block_observations') and detail.startswith('Size: '):
            continue
        rows.append({'kind': 'lvm-capacity' if node['kind'] in ('physical_volume', 'volume_group')
                     and detail.startswith(('Size: ', 'Free: ')) else 'device-identification', 'text': detail, 'y': y})
        y += 14
    vlans = value(attribute(node.get('observations', {}), 'bridge_vlans'), [])
    if vlans:
        rows.append({'kind': 'device-identification', 'text': 'VLANs:', 'y': y})
        y += 14
    if show_list:
        for vlan in vlans:
            rows.append({'kind': 'bridge-vlan', 'text': LIST_PREFIX + vlan, 'y': y})
            y += 14
    height = max(38, rows[-1]['y'] + 13 if rows else 38)
    if node.get('partition_rows'):
        height += 8 + PARTITION_PITCH * len(node['partition_rows'])
    return {'rows': rows, 'height': height}


def storage_controller_type(node):
    if node.get('controller_type'):
        return node['controller_type']
    driver = str(value(node.get('driver', {}), '')).lower()
    name = node['name'].lower()
    if 'mmc' in name or any(token in driver for token in ('sdhci', 'mshc', 'mmc')):
        return 'SD/MMC'
    if 'spi' in name or 'spi' in driver:
        return 'SPI'
    if 'ahci' in driver or 'sata' in driver:
        return 'SATA'
    if 'sas' in driver:
        return 'SAS'
    if 'scsi' in driver:
        return 'SCSI'
    return 'Storage'


CARD_WIDTH, CARD_HEIGHT, COLUMN_GAP, ROW_GAP, DIAGRAM_MARGIN = 300, 100, 220, 40, 64
DEPENDENCY_GAP = 96


def diagram_layout(view):
    children, positions = {}, {}
    for node in view["nodes"]:
        if not node.get("software") and not node.get("embedded_in"):
            children.setdefault(node["parent"], []).append(node["id"])
    cursor = DIAGRAM_MARGIN
    nodes = {n["id"]: n for n in view["nodes"]}
    edges = {e["child"]: e for e in view["edges"]}
    heights = {ident: device_content(node)["height"] for ident, node in nodes.items()}

    def place(ident, x):
        nonlocal cursor
        domain_padding = 26 if nodes[ident]["kind"] == "pci_root" else 0
        group = value(nodes[ident]['iommu_group'])
        parent = nodes.get(nodes[ident]['parent'])
        parent_group = value(parent['iommu_group']) if parent else None
        region_padding = 16 if group is not None and group != parent_group else 0
        cursor += domain_padding + region_padding
        start = cursor
        descendants = []
        branch = children.get(ident, [])
        if branch:
            occupied = []
            for child in branch:
                members = place(child, x + device_width(nodes[ident]) + edge_gap(edges[child], nodes))
                subtree = {'nodes': [nodes[i] for i in members]}
                bounds = [positions[i] for i in members] + [
                    f['bounds'] for f in diagram_groups(subtree, positions)]
                shift = max([0] + [a['y'] + a['height'] + 8 - b['y']
                    for a in occupied for b in bounds
                    if a['x'] < b['x'] + b['width'] and b['x'] < a['x'] + a['width']])
                if shift:
                    for member in members:
                        positions[member]['y'] += shift
                    cursor += shift
                    bounds = [positions[i] for i in members] + [
                        f['bounds'] for f in diagram_groups(subtree, positions)]
                occupied.extend(dict(b) for b in bounds)
                descendants.extend(members)
            first = positions[branch[0]]
            y = first['y'] + (first['height'] - heights[ident]) / 2
        else:
            y = cursor
        if y < start:
            offset = start - y
            for child in descendants:
                positions[child]['y'] += offset
            cursor += offset
            y += offset
        cursor = max(cursor, y + heights[ident] + ROW_GAP) + domain_padding + region_padding
        positions[ident] = {"x": x,
                            "y": y, "width": device_width(nodes[ident]), "height": heights[ident]}
        embedded = place_partition_rows(nodes[ident], positions)
        return descendants + [ident] + embedded
    for root in children.get(None, []):
        place(root, DIAGRAM_MARGIN)
    titles = [dict(x=f['bounds']['title_x'], y=f['bounds']['title_y'] - 16,
                   width=max(100, len(f['label']) * 7.3), height=20)
              for f in diagram_groups(view, positions)]
    dependency_positions(view['nodes'], view['edges'], positions, heights,
                         DIAGRAM_MARGIN, CARD_WIDTH, DEPENDENCY_GAP, ROW_GAP, titles=titles)
    return positions


def edge_geometry(parent, child):
    """Route one connection between the device shape boundaries."""
    sx, sy = parent["x"] + parent["width"], parent["y"] + parent["height"] / 2
    tx, ty = child["x"], child["y"] + child["height"] / 2
    bend = sx + min(24, (tx - sx) / 3)
    return {"paths": [f"M{sx} {sy}H{bend}V{ty}H{tx}"],
            "label_x": bend + 8, "label_y": ty - 10,
            "start": [sx, sy], "end": [tx, ty]}


def volume_group_trunks(nodes, edges, positions):
    trunks = {}
    for edge in edges:
        parent, child = edge['parent'], edge['child']
        if (edge['kind'] == 'dependency' and parent in positions and child in positions
                and nodes[parent]['kind'] == 'volume_group'):
            p, q = positions[parent], positions[child]
            left, source_y = p['x'] + p['width'] + 16, p['y'] + p['height'] / 2
            target_y = q['y'] + q['height'] / 2
            trunk = trunks.setdefault(parent, dict(left=left, right=q['x'] - 16,
                                                   source_y=source_y, targets=[]))
            trunk['right'] = min(trunk['right'], q['x'] - 16)
            trunk['targets'].append(target_y)

    bends = {}
    remaining = sorted((parent for parent in trunks if trunks[parent]['left'] < trunks[parent]['right']),
                       key=lambda parent: (trunks[parent]['right'], parent))

    def vertical_order(parent):
        trunk = trunks[parent]
        center = (min(trunk['targets']) + max(trunk['targets'])) / 2
        source_y = trunk['source_y']
        return (source_y if center < source_y else -source_y), parent

    while remaining:
        # Group trunks with a common interval, including staggered columns.
        right = trunks[remaining[0]]['right']
        peers = [parent for parent in remaining if trunks[parent]['left'] < right]
        left = max(trunks[parent]['left'] for parent in peers)
        for rank, parent in enumerate(sorted(peers, key=vertical_order), 1):
            bends[parent] = left + (right - left) * rank / (len(peers) + 1)
        remaining = [parent for parent in remaining if parent not in bends]
    return bends


def dependency_bends(positions, edges):
    providers = {}
    for edge in edges:
        if edge['kind'] == 'dependency' and edge['parent'] in positions and edge['child'] in positions:
            providers.setdefault(edge['child'], set()).add(edge['parent'])

    centers = {ident: p['y'] + p['height'] / 2 for ident, p in positions.items()}
    columns = {}
    for child, parents in providers.items():
        families = columns.setdefault(positions[child]['x'], {})
        families.setdefault(tuple(sorted(parents)), []).append(child)

    bends = {}
    for x, families in columns.items():
        spans = []
        for parents, children in families.items():
            heights = [centers[ident] for ident in (*parents, *children)]
            top, bottom = min(heights), max(heights)
            if top < bottom:
                spans.append((top, bottom, children))
        lane_ends, assignments = [], []
        for top, bottom, children in sorted(spans, key=lambda span: span[:2]):
            lane = next((i for i, end in enumerate(lane_ends) if end < top), len(lane_ends))
            if lane == len(lane_ends):
                lane_ends.append(bottom)
            else:
                lane_ends[lane] = bottom
            assignments.append((children, lane))
        for children, lane in assignments:
            bend = x - 16 - 56 * (lane + 1) / (len(lane_ends) + 1)
            bends.update(dict.fromkeys(children, bend))
    return bends


def dependency_geometry(edge, positions, bend=None):
    parent, child = positions[edge['parent']], positions[edge['child']]
    sx, sy = parent['x'] + parent['width'], parent['y'] + parent['height'] / 2
    tx, ty = child['x'], child['y'] + child['height'] / 2
    if bend is None:
        bend = tx - 44
    obstacles = [p for ident, p in positions.items()
                 if ident not in (edge['parent'], edge['child'], edge.get('parent_container'))]
    endpoints = [parent, child]

    segment_hits = {}
    boxes = [(p['x'] - pad, p['x'] + p['width'] + pad,
              p['y'] - pad, p['y'] + p['height'] + pad)
             for p in obstacles + endpoints
             for pad in [0 if p is parent or p is child else 8]]

    def score(points):
        hits, length = 0, 0
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            length += abs(ax - bx) + abs(ay - by)
            key = (min(ax, bx), min(ay, by), max(ax, bx), max(ay, by))
            if key not in segment_hits:
                segment_hits[key] = sum(
                    (ay == by and top < ay < bottom and max(ax, bx) > left and min(ax, bx) < right)
                    or (ax == bx and left < ax < right and max(ay, by) > top and min(ay, by) < bottom)
                    for left, right, top, bottom in boxes)
            hits += segment_hits[key]
        return hits, length

    direct = [(sx, sy), (bend, sy), (bend, ty), (tx, ty)]
    points = direct
    if score(direct)[0]:
        candidates = [direct]
        relevant = [p for p in obstacles if p['x'] < tx and p['x'] + p['width'] > sx]
        corridors = [sx + 12] + sorted({p['x'] + p['width'] + 12 for p in relevant})
        lanes = [sy, ty] + [y for p in relevant + endpoints
                            for y in (p['y'] - 12, p['y'] + p['height'] + 12)]
        for corridor in corridors:
            for lane in lanes:
                for terminal in (bend, tx - 12):
                    candidates.append([(sx, sy), (corridor, sy), (corridor, lane),
                                       (terminal, lane), (terminal, ty), (tx, ty)])
        points = min(candidates, key=score)
    path = 'M' + str(sx) + ' ' + str(sy)
    for (ax, ay), (bx, by) in zip(points, points[1:]):
        path += ('H' + str(bx)) if ay == by else ('V' + str(by))
    return dict(paths=[path], label_x=bend + 8, label_y=ty - 10,
                start=[sx, sy], end=[tx, ty], points=points)


def pci_rate_labels(edge, nodes):
    return (edge['kind'] in ('physical', 'unresolved')
            and nodes[edge['parent']]['kind'] == nodes[edge['child']]['kind'] == 'pci')


def directional_rate_label(edge):
    return ' · '.join(side.upper() + ': ' + format_rate(edge[side + '_rate']) for side in ('tx', 'rx'))


def edge_gap(edge, nodes):
    if 'display_mode' in edge:
        return max(96, len(display_edge_label(edge)) * 6 + 48)
    if 'tx_rate' in edge and 'rx_rate' in edge:
        return max(COLUMN_GAP, len(directional_rate_label(edge)) * 6 + 40)
    return COLUMN_GAP if 'shared_link' in edge or pci_rate_labels(edge, nodes) else 72


def display_edge_label(edge):
    mode = edge['display_mode']
    return value(mode, STATUS_TEXT.get(mode['status'], 'Unknown'))


def frame_bounds(members, positions, kind, label=""):
    boxes = [positions[ident] for ident in members]
    left, top = min(b["x"] for b in boxes), min(b["y"] for b in boxes)
    right = max(b["x"] + b["width"] for b in boxes)
    bottom = max(b["y"] + b["height"] for b in boxes)
    px, pt, pb = {"domain": (24, 16, 16), "iommu": (14, 10, 10), "bundle": (6, 6, 6)}[kind]
    title_x = left - px + 9
    title_width = max(100, len(label) * 7.3)
    local_top = min(b['y'] for b in boxes if b['x'] < title_x + title_width and b['x'] + b['width'] > title_x)
    title_y = local_top - 10
    frame_top = min(top - pt, title_y - 16)
    return {"x": left - px, "y": frame_top, "width": right - left + px * 2,
            "height": bottom - frame_top + pb, "title_x": title_x, "title_y": title_y}


def io_sides(node):
    direction = value(node.get('io_direction', {}), '').lower()
    return {side for side in ('input', 'output') if side in direction}


def io_contents(nodes):
    sides = [io_sides(n) for n in nodes]
    if not sides or any(not side for side in sides):
        return 'devices'
    combined = set().union(*sides)
    return 'inputs/outputs' if len(combined) == 2 else 'inputs' if 'input' in combined else 'outputs'


def diagram_groups(view, positions):
    nodes = [n for n in view["nodes"] if not n.get("software")]
    children = {}
    for node in nodes:
        children.setdefault(node["parent"], []).append(node["id"])

    def descendants(ident):
        result = [ident]
        result.extend(n['id'] for n in view['nodes'] if n.get('software') and n['id'] in positions
                      and value(n.get('pci_domain', {})) == ident)
        for child in children.get(ident, []):
            result.extend(descendants(child))
        return result

    frames = []
    for node in nodes:
        ident, kind = node["id"], node["kind"]
        label = None
        if kind == "pci_root":
            frames.append({"kind": "domain", "label": "PCI domain · devices",
                           "members": descendants(ident), "color": "#64748b"})
        if kind == "mmc_card":
            card_type = mmc_card_type(node)
            label = card_type + " card · " + ("storage" if card_type == "SD" else "hardware areas")
        elif "nvme_observations" in node:
            label = "NVMe controller · devices"
        elif kind == "pci_controller":
            label = "PCI host controller · buses"
        elif kind == "usb_controller":
            label = "USB controller · devices"
        elif kind == "storage_controller":
            label = storage_controller_type(node) + ' controller · devices'
        elif kind == "network_controller":
            label = "Network controller · interfaces"
        elif kind == 'bluetooth_controller':
            label = 'Bluetooth controller · devices'
        elif kind == "pci":
            code = value(node.get("observations", {}).get("attributes", {}).get("class", {}), "")
            if code.startswith("0x0805") or any(n["parent"] == ident and n["kind"] == "mmc_host" for n in nodes):
                label = "SD/MMC controller · devices"
            elif code.startswith("0x0c03"):
                label = "USB controller · devices"
            elif code.startswith(("0x0106", "0x0107", "0x0100")):
                label = {'0x0106': 'SATA', '0x0107': 'SAS', '0x0100': 'SCSI'}[code[:6]] + ' controller · devices'
            elif code.startswith("0x0200"):
                label = "Ethernet controller · interfaces"
        io_kinds = {n['kind'] for n in nodes if n['parent'] == ident}
        if kind == 'audio_card':
            label = 'Audio card · ' + io_contents([n for n in nodes if n['parent'] == ident])
        elif io_kinds & {'display_output', 'video_io', 'audio_card'}:
            contents = io_contents([n for n in nodes if n['parent'] == ident])
            label = 'Multimedia controller · ' + contents
            if io_kinds <= {'display_output'}:
                label = 'Display controller · outputs'
            elif io_kinds <= {'video_io'}:
                label = 'Video device · ' + contents
            elif io_kinds <= {'audio_card'}:
                label = 'Audio controller · ' + contents
        if any(n['parent'] == ident and n['kind'] == 'network_interface' for n in nodes):
            label = label or 'Network controller · interfaces'
        if label and children.get(ident):
            frames.append({"kind": "bundle", "label": label, "members": descendants(ident), "color": "#506777"})

    # A group can have multiple disconnected regions. Never frame unrelated nodes as members.
    runs, run, previous = [], [], None
    for node in nodes:
        group = value(node["iommu_group"])
        if group != previous or group is None:
            if run:
                runs.append((previous, run))
            run = []
        if group is not None:
            run.append(node["id"])
        previous = group
    if run:
        runs.append((previous, run))
    for group, members in runs:
        bounds = frame_bounds(members, positions, "iommu")
        outsiders = [n for n in nodes if n["id"] not in members]
        collision = any(b["x"] < bounds["x"] + bounds["width"] and b["x"] + b["width"] > bounds["x"]
                        and b["y"] < bounds["y"] + bounds["height"] and b["y"] + b["height"] > bounds["y"]
                        for b in (positions[n["id"]] for n in outsiders))
        regions = [[ident] for ident in members] if collision else [members]
        for region in regions:
            frames.append({"kind": "iommu", "label": "IOMMU group " + str(group), "group": group,
                           "members": region, "color": f"hsl({group * 137.508 % 360:.1f},40%,48%)"})
    for i, frame in enumerate(frames):
        frame["id"] = "frame-" + str(i)
        frame["bounds"] = frame_bounds(frame["members"], positions, frame["kind"], frame["label"])
    reserve_nested_titles(frames)
    return sorted(frames, key=lambda f: f["bounds"]["width"] * f["bounds"]["height"], reverse=True)


def reserve_nested_titles(frames):
    rank = {'bundle': 0, 'iommu': 1, 'domain': 2}
    ordered = sorted(frames, key=lambda f: (len(f['members']), rank[f['kind']]))
    for i, outer in enumerate(ordered):
        b = outer['bounds']
        bottom = b['y'] + b['height']
        members = set(outer['members'])
        title_right = b['title_x'] + max(100, len(outer['label']) * 7.3)
        for inner in ordered[:i]:
            p = inner['bounds']
            if not set(inner['members']) <= members:
                continue
            if p['x'] < title_right and p['x'] + p['width'] > b['title_x']:
                b['title_y'] = min(b['title_y'], p['y'] - 10)
            right = max(b['x'] + b['width'], p['x'] + p['width'] + 6)
            b['x'] = min(b['x'], p['x'] - 6)
            b['width'] = right - b['x']
            b['y'] = min(b['y'], p['y'] - 6)
            bottom = max(bottom, p['y'] + p['height'] + 6)
        b['y'] = min(b['y'], b['title_y'] - 16)
        b['height'] = bottom - b['y']
        b['title_x'] = b['x'] + 9
        b['title_y'] = b['y'] + 16


def pci_functions(node, children):
    """Functional roles supported by endpoints owned by this PCI function."""
    types = {'mmc_host': 'SD Host controller', 'usb': 'USB controller',
             'bluetooth_controller': 'Bluetooth', 'ata_port': 'SATA controller',
             'scsi_host': 'SCSI storage controller',
             'sas_port': 'Serial Attached SCSI controller', 'sas_phy': 'Serial Attached SCSI controller',
             'display_output': 'Display controller', 'video_io': 'Multimedia video controller',
             'audio_card': 'Audio device'}
    functions = {}
    for child in children:
        title = types.get(child['kind'])
        if child['kind'] == 'network_interface':
            title = 'Network controller' if child.get('wlan') else 'Ethernet controller'
        if title:
            functions.setdefault(title, []).append(child['id'])
    if 'nvme_observations' in node:
        functions['Non-Volatile memory controller'] = [node['nvme_observations']['path']]

    def combine(titles, combined):
        present = [title for title in titles if title in functions]
        if len(present) > 1:
            evidence = [ident for title in present for ident in functions.pop(title)]
            functions[combined] = evidence

    combine(('SCSI storage controller', 'Serial Attached SCSI controller'), 'Serial Attached SCSI controller')
    combine(('Display controller', 'Multimedia video controller', 'Audio device'), 'Multimedia controller')
    combine(('Ethernet controller', 'Network controller'), 'Network controller')
    return {title: sorted(evidence, key=natural) for title, evidence in sorted(functions.items())}


def pci_type(node):
    raw = value(attribute(node.get('observations', {}), 'class'), '')
    code = int(raw, 16) if re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]{6}', raw) else None
    base, subclass = (code >> 16, code >> 8) if code is not None else (None, None)
    names = {
        0x0600: 'Host bridge', 0x0601: 'ISA bridge', 0x0602: 'EISA bridge',
        0x0603: 'MicroChannel bridge', 0x0604: 'PCI bridge',
        0x0605: 'PCMCIA bridge', 0x0606: 'NuBus bridge',
        0x0607: 'CardBus bridge', 0x0608: 'RACEway bridge',
        0x0609: 'Semi-transparent PCI-to-PCI bridge',
        0x060a: 'InfiniBand to PCI host bridge',
        0x0000: 'Non-VGA unclassified device', 0x0001: 'VGA compatible unclassified device',
        0x0100: 'SCSI storage controller', 0x0101: 'IDE interface',
        0x0102: 'Floppy disk controller', 0x0103: 'IPI bus controller',
        0x0104: 'RAID bus controller', 0x0105: 'ATA controller',
        0x0106: 'SATA controller', 0x0107: 'Serial Attached SCSI controller',
        0x0108: 'Non-Volatile memory controller', 0x0109: 'Universal Flash Storage controller',
        0x0200: 'Ethernet controller', 0x0201: 'Token ring network controller',
        0x0202: 'FDDI network controller', 0x0203: 'ATM network controller',
        0x0204: 'ISDN controller', 0x0207: 'Infiniband controller',
        0x0208: 'Fabric controller',
        0x0300: 'VGA compatible controller', 0x0301: 'XGA compatible controller', 0x0302: '3D controller',
        0x0400: 'Multimedia video controller', 0x0401: 'Multimedia audio controller',
        0x0402: 'Computer telephony device', 0x0403: 'Audio device',
        0x0500: 'RAM memory', 0x0501: 'Flash memory',
        0x0700: 'Serial controller', 0x0701: 'Parallel controller',
        0x0702: 'Multiport serial controller', 0x0703: 'Modem',
        0x0800: 'PIC', 0x0801: 'DMA controller',
        0x0802: 'Timer', 0x0803: 'RTC', 0x0804: 'PCI Hot-plug controller',
        0x0805: 'SD Host controller', 0x0806: 'IOMMU',
        0x0900: 'Keyboard controller', 0x0901: 'Digitizer Pen',
        0x0902: 'Mouse controller', 0x0903: 'Scanner controller',
        0x0904: 'Gameport controller',
        0x0c00: 'FireWire (IEEE 1394)', 0x0c01: 'ACCESS Bus', 0x0c02: 'SSA',
        0x0c03: 'USB controller', 0x0c04: 'Fibre Channel',
        0x0c05: 'SMBus', 0x0c06: 'InfiniBand', 0x0c07: 'IPMI Interface',
        0x0c08: 'SERCOS interface', 0x0c09: 'CANBUS',
        0x0d11: 'Bluetooth', 0x0d20: '802.11a 5 GHz controller',
        0x0d21: '802.11b 2.4 GHz controller', 0x1000: 'Network and computing encryption device',
        0x1010: 'Entertainment encryption device', 0x1100: 'DPIO module',
        0x1101: 'Performance counters', 0x1110: 'Communication synchronizer',
        0x1120: 'Signal processing management',
    }
    bases = {0x00: 'Unclassified device', 0x01: 'Mass storage controller',
             0x02: 'Network controller', 0x03: 'Display controller',
             0x04: 'Multimedia controller', 0x05: 'Memory controller',
             0x06: 'Bridge', 0x07: 'Communication controller', 0x08: 'Generic system peripheral',
             0x09: 'Input device controller', 0x0a: 'Docking station',
             0x0b: 'Processor', 0x0c: 'Serial bus controller',
             0x0d: 'Wireless controller', 0x0e: 'Intelligent controller',
             0x0f: 'Satellite communications controller', 0x10: 'Encryption controller',
             0x11: 'Signal processing controller', 0x12: 'Processing accelerators',
             0x13: 'Non-Essential Instrumentation', 0x40: 'Coprocessor'}
    if subclass in names and subclass != 0x0000:
        return names[subclass]
    if node.get('functions'):
        return ' / '.join(sorted(node['functions']))
    return names.get(subclass, bases.get(base, 'Unknown device'))


def mmc_card_type(node):
    observed = node.get('card_type') or value(attribute(node.get('observations', {}), 'type'))
    return observed if observed in ('SD', 'MMC', 'SDIO', 'SDcombo') else 'SD/MMC'


def device_type(node):
    kind = node["kind"]
    if kind == 'platform_device':
        role = node.get('wrapper_role')
        title = remove_suffix(role, ' controller') + ' wrapper' if role else 'Platform device'
        return title, 'rounded', '#536b61'
    if kind == 'partition':
        return 'Partition', 'rounded', '#7b4797'
    if node.get('software'):
        title = {'bcache_device': 'bcache', 'raid_array': 'RAID array', 'physical_volume': 'LVM PV', 'volume_group': 'LVM VG',
                 'logical_volume': 'LVM LV', 'partition': 'Partition', 'mapped_block': 'Device mapper',
                 'software_block': 'Block device', 'ram_disk': 'RAM disk'}.get(kind)
        if node.get('thin_pool'):
            title = 'LVM Thin Pool'
        if kind == 'raid_array':
            profile = value(attribute(node['observations'], 'md/level'), '')
            match = re.fullmatch(r'raid([0-9]+)', profile)
            title = ('RAID ' + match[1] if match else profile.capitalize()) + ' array' if profile else title
        if kind == 'software_network':
            raw = value(attribute(node['observations'], 'net_kind'), 'virtual')
            title = {'bridge': 'Bridge', 'bond': 'Bond', 'vlan': 'VLAN', 'veth': 'veth', 'tun': 'TUN/TAP'}.get(raw, raw.capitalize())
            if raw == 'tun':
                exact = value(attribute(node['observations'], 'tun_type'))
                if exact not in ('1', '2'):
                    try:
                        exact = str(int(value(attribute(node['observations'], 'tun_flags'), ''), 0) & 3)
                    except ValueError:
                        exact = None
                title = {'1': 'TUN', '2': 'TAP'}.get(exact, 'TUN/TAP')
        return title, 'rounded', '#536b61'
    if kind == 'bluetooth_controller':
        return 'Bluetooth controller', 'rounded', '#315ca1'
    if kind == 'bluetooth_audio':
        direction = node.get('direction')
        return ('Audio ' + direction if direction else 'Bluetooth audio'), 'rounded', '#685197'
    if kind == 'wireless_ap':
        return 'Access point', 'rounded', '#176b55'
    if kind == 'display_sink':
        return node['form'], 'rounded', '#685197'
    if kind in ('display_output', 'video_io', 'audio_card', 'audio_pcm', 'multimedia_controller'):
        title = {'display_output': 'Display output', 'video_io': 'Video device',
                 'audio_card': 'Audio card', 'multimedia_controller': 'Multimedia controller'}.get(kind)
        if kind == 'audio_card':
            sides = io_sides(node)
            title = ('Audio input/output' if len(sides) == 2 else 'Audio input' if 'input' in sides else
                     'Audio output' if 'output' in sides else title)
        if kind == 'video_io':
            direction = value(node.get('io_direction', {}), '')
            sides = io_sides(node)
            if 'memory-to-memory' in direction:
                title = 'Video processing'
            elif len(sides) == 2:
                title = 'Video input/output'
            elif len(sides) == 1:
                title = 'Video ' + ('metadata ' if 'metadata' in direction else '') + next(iter(sides))
        if kind == 'audio_pcm':
            title = 'Audio ' + node['direction']
        return title, 'rounded', '#685197'
    if kind == 'storage_controller':
        return storage_controller_type(node) + ' controller', 'rounded', '#536b61'
    if kind == 'network_controller':
        return 'Network controller', 'rounded', '#176b55'
    if kind == 'input_event':
        return 'Input event', 'rounded', '#536b61'
    if kind == 'network_interface':
        return ('WLAN' if node.get('wlan') else 'Ethernet'), 'rounded', '#176b55'
    if kind == "usb":
        return "USB", "hexagon", "#176ba0"
    if kind == "pci":
        return pci_type(node), "rectangle", "#475569"
    if kind in ("mmc_card", "mmc_area"):
        return mmc_card_type(node), "card", "#956500"
    if kind == 'scsi_device':
        transport = node.get('transport', 'SCSI')
        return ('USB storage' if transport == 'USB' else transport + ' device'), 'rectangle', '#7b4797'
    if kind == 'flash':
        medium = value(attribute(node.get('observations', {}), 'type'))
        title = {'nor': 'NOR Flash', 'nand': 'NAND Flash', 'mlc-nand': 'MLC NAND Flash',
                 'dataflash': 'DataFlash', 'ram': 'MTD RAM', 'rom': 'MTD ROM',
                 'ubi': 'UBI-backed MTD'}.get(medium, 'Flash')
        return ('MTD partition' if node.get('mtd_partition') else title), 'rectangle', '#7b4797'
    if kind == 'ubi_volume':
        volume_type = value(attribute(node.get('observations', {}), 'type'))
        title = {'static': 'UBI static volume', 'dynamic': 'UBI dynamic volume'}.get(volume_type, 'UBI volume')
        return title, 'rectangle', '#7b4797'
    if kind in ("nvme_namespace", "nvme_reference", "mtd_block", "block_device", "virtio_block",
                "ubi_device", "ubi_block"):
        return {"nvme_namespace": "NVMe namespace", "nvme_reference": "NVMe reference",
                "mtd_block": "MTD block", "block_device": "Block device", "virtio_block": "VirtIO block",
                "ubi_device": "UBI device",
                "ubi_block": "UBI block"}[kind], "rectangle", "#7b4797"
    return {"system": "System", "pci_root": "PCI Root", "pci_controller": "PCI host controller", "usb_controller": "USB controller", "usb_gadget": "USB gadget", "mmc_host": "SD/MMC host",
            "ata_port": "SATA port", "scsi_host": "SCSI host", "scsi_target": "SCSI target",
            "storage_controller": "Storage controller", 'sas_phy': 'SAS PHY', 'sas_port': 'SAS port',
            'sas_expander': 'SAS expander', 'unavailable_devices': 'Unavailable'}.get(kind, kind.replace('_', ' ').capitalize()), "rounded", "#536b61"


def collection_diagnostics(view):
    """Keep read failures discoverable, including errors with no device record."""
    diagnostics = {}
    def inspect(obj, node_id=None):
        if isinstance(obj, dict):
            if obj.get('status') in ('permission_denied', 'read_error', 'device_gone'):
                for source in obj.get('sources', []):
                    key = (source, obj['status'])
                    entry = diagnostics.setdefault(key, {'source': source, 'status': obj['status'],
                                                          'details': [], 'nodes': []})
                    if obj not in entry['details']:
                        entry['details'].append(obj)
                    if node_id and node_id not in entry['nodes']:
                        entry['nodes'].append(node_id)
            for child in obj.values():
                inspect(child, node_id)
        elif isinstance(obj, list):
            for child in obj:
                inspect(child, node_id)
    for node in view['nodes']:
        inspect(node, node['id'])
    inspect(view.get('collection_errors', []))
    return list(diagnostics.values())


def diagnostic_identity(node):
    """Readable identification, independent of availability and operating state."""
    parts = []
    for record in (node.get('observations', {}), node.get('nvme_observations', {}), node.get('device_observations', {})):
        for text in [record.get('id_label')] + [
                value(attribute(record, key)) for key in
                ('manufacturer', 'product', 'model', 'name', 'vendor', 'device',
                 'idVendor', 'idProduct', 'address', 'serial', 'firmware_rev', 'Name', 'Alias', 'Address')]:
            if text and str(text) != node['name'] and str(text) not in parts:
                parts.append(str(text))
    if 'ata_identity' in node:
        for key in ('model', 'serial', 'firmware'):
            text = value(node['ata_identity'][key])
            if text and str(text) not in parts:
                parts.append(str(text))
    return ' · '.join(parts)


def diagnostic_targets(view, diagnostics):
    """Detail-only identities for failures outside the rendered topology."""
    targets = {}
    for diagnostic in diagnostics:
        if diagnostic['nodes']:
            continue
        source = diagnostic['source']
        path = (source if any(d.get('operation') == 'enumerate' for d in diagnostic['details'])
                else source.rpartition('/')[0] or source)
        ident = 'diagnostic:' + path
        kind = 'network_interface' if path.startswith('class/net/') else 'unavailable_devices'
        targets.setdefault(ident, {'id': ident, 'kind': kind, 'name': path.rsplit('/', 1)[-1],
                                   'label': path, 'sysfs_path': path})
        diagnostic['absent_target'] = ident
    return targets


CSS = """
body{font:13px system-ui,sans-serif;margin:0;padding:16px;box-sizing:border-box;height:100vh;height:100dvh;display:flex;flex-direction:column;color:#243044;background:#fff}body> :not(#viewport){flex-shrink:0}h1{font-size:19px;margin:0 0 6px}
button,input{font:inherit}button{cursor:pointer}.warning{background:#fff2c8;padding:7px}.metadata{color:#64748b;font-size:12px}
.diagnostics{margin:14px;overflow-wrap:anywhere}.diagnostics ul{padding-left:20px}.diagnostics button{margin:3px}.diagnostic-node{border-radius:0}.diagnostics s button{text-decoration:line-through}#inspector-data mark{background:#ffe08a;color:inherit}
.toolbar{position:fixed;z-index:2;top:24px;right:24px;max-width:calc(100vw - 64px);display:flex;align-items:center;flex-wrap:wrap;gap:7px;padding:8px;background:#fffffff2;border:1px solid #cbd5e1;border-radius:6px;box-shadow:0 2px 8px #0002}.toolbar input[type="search"]{width:150px;min-width:0}.legend{font-size:12px;margin:8px 0}.rate-key{margin-right:12px}
.legend{position:fixed;z-index:2;bottom:24px;left:24px;max-width:calc(100vw - 64px);box-sizing:border-box;margin:0;padding:8px;background:#fffffff2;border:1px solid #cbd5e1;border-radius:6px;box-shadow:0 2px 8px #0002}
dialog{max-width:min(620px,calc(100vw - 64px));max-height:80dvh;overflow:auto;border:1px solid #94a3b8;border-radius:8px;padding:18px;color:inherit}dialog::backdrop{background:#0004}
#viewport{flex:1;min-height:0;overflow:auto;border:1px solid #cbd5e1;background:#fafcfe;cursor:grab}
#diagram{display:block;max-width:none}svg text{font-family:system-ui,sans-serif}.device-node{cursor:pointer;outline:none}
svg text[data-list-row]{font-family:monospace}
.device-node[data-collapsed="true"] > [data-list-row]{display:none}
.device-node[data-collapsed="true"] > [data-list-row] ~ text:not([data-list-row]){transform:translateY(var(--list-offset))}
.device-node:focus>.device-shape{stroke-width:3}.device-shape{stroke-width:1.5}.toggle{cursor:pointer}.edge{pointer-events:none}
.edge-label{font-size:10px;fill:#475569}
.frame-label{font-size:12px;font-weight:600}
#inspector{width:min(760px,calc(100vw - 64px));height:min(700px,80dvh);max-width:none;max-height:none;box-sizing:border-box;padding:0;overflow:hidden;box-shadow:0 3px 20px #0002}
#inspector[open]{display:flex;flex-direction:column}#info{padding:0}#info .metadata,#info .warning{margin:14px}.popup-header{position:sticky;top:0;z-index:1;background:white;flex:none;display:flex;align-items:flex-start;gap:12px;padding:14px;border-bottom:1px solid #cbd5e1}.popup-header h1,.popup-header h2{flex:1;min-width:0;overflow-wrap:anywhere;font-size:16px;margin:0}.popup-close{flex:none;width:30px;height:30px;font-size:23px;line-height:1;border:0;background:transparent;border-radius:4px}.popup-close:hover{background:#eef2f6}
#inspector-data{flex:1;min-height:0;overflow:auto;margin:0;padding:14px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:11px}[hidden]{display:none!important}
"""
JS = """
const data=JSON.parse(document.getElementById('diagram-data').textContent);
const svg=document.getElementById('diagram'),viewport=document.getElementById('viewport');
const byId=new Map(data.nodes.map(n=>[n.id,n])),children=new Map();
for(const n of data.nodes.filter(n=>!n.software&&!n.embedded_in)){if(!children.has(n.parent))children.set(n.parent,[]);children.get(n.parent).push(n.id);}
const nodeElements=new Map([...svg.querySelectorAll('.device-node')].map(e=>[e.dataset.nodeId,e]));
const edgeElements=[...svg.querySelectorAll('.edge')].sort((a,b)=>Number(a.dataset.edgeId)-Number(b.dataset.edgeId));
const predecessors=new Map();for(const e of data.edges){if(!predecessors.has(e.child))predecessors.set(e.child,[]);predecessors.get(e.child).push(e.parent);}
const c=data.constants;let collapsed=new Set(),saved=null,scale=1,dimensions={};
function resize(){svg.style.width=dimensions.width*scale+'px';svg.style.height=dimensions.height*scale+'px';document.getElementById('zoom-value').textContent=Math.round(scale*100)+'%';}
function enclosureBounds(positions,frames){
 const frameBounds=new Map();
 for(const frame of frames){const ps=frame.members.map(id=>positions.get(id)).filter(Boolean);if(!ps.length)continue;
 const pad=frame.kind==='domain'?[24,16,16]:frame.kind==='iommu'?[14,10,10]:[6,6,6];
 const left=Math.min(...ps.map(p=>p.x)),top=Math.min(...ps.map(p=>p.y)),x=left-pad[0];
 const titleX=x+9,titleWidth=Math.max(100,frame.label.length*7.3);
 const localTop=Math.min(...ps.filter(p=>p.x<titleX+titleWidth&&p.x+p.width>titleX).map(p=>p.y));
 const titleY=localTop-10,y=Math.min(top-pad[1],titleY-16);
 frameBounds.set(frame.id,{x,y,width:Math.max(...ps.map(p=>p.x+p.width))-x+pad[0],height:Math.max(...ps.map(p=>p.y+p.height))-y+pad[2],titleX,titleY});}
 const rank={bundle:0,iommu:1,domain:2},ordered=[...frames].sort((a,b)=>a.members.length-b.members.length||rank[a.kind]-rank[b.kind]);
 for(let i=0;i<ordered.length;i++){const outer=ordered[i],b=frameBounds.get(outer.id);if(!b)continue;let bottom=b.y+b.height;const members=new Set(outer.members),titleRight=b.titleX+Math.max(100,outer.label.length*7.3);
 for(const inner of ordered.slice(0,i)){const p=frameBounds.get(inner.id);if(!p||!inner.members.every(id=>members.has(id)))continue;if(p.x<titleRight&&p.x+p.width>b.titleX)b.titleY=Math.min(b.titleY,p.y-10);const right=Math.max(b.x+b.width,p.x+p.width+6);b.x=Math.min(b.x,p.x-6);b.width=right-b.x;b.y=Math.min(b.y,p.y-6);bottom=Math.max(bottom,p.y+p.height+6);}
 b.y=Math.min(b.y,b.titleY-16);b.height=bottom-b.y;b.titleX=b.x+9;b.titleY=b.y+16;}
 return frameBounds;
}
function volumeGroupTrunks(positions,searching){
 const trunks=new Map(),bends=new Map();
 for(const {kind,parent,child} of data.edges){
  const p=positions.get(parent),q=positions.get(child);
  if(kind!=='dependency'||!p||!q||(!searching&&collapsed.has(parent))
     ||byId.get(parent).kind!=='volume_group')continue;
  if(!trunks.has(parent))trunks.set(parent,{parent,left:p.x+p.width+16,right:q.x-16,sourceY:p.y+p.height/2,targets:[]});
  const trunk=trunks.get(parent);
  trunk.right=Math.min(trunk.right,q.x-16);
  trunk.targets.push(q.y+q.height/2);
 }
 const byParent=(a,b)=>a.parent<b.parent?-1:a.parent>b.parent?1:0;
 function verticalOrder({sourceY,targets}){
  const center=(Math.min(...targets)+Math.max(...targets))/2;
  return center<sourceY?sourceY:-sourceY;
 }
 let remaining=[...trunks.values()].filter(t=>t.left<t.right).sort((a,b)=>a.right-b.right||byParent(a,b));
 while(remaining.length){
  const {right}=remaining[0],peers=remaining.filter(t=>t.left<right);
  const left=Math.max(...peers.map(t=>t.left));
  peers.sort((a,b)=>verticalOrder(a)-verticalOrder(b)||byParent(a,b));
  for(const [index,trunk] of peers.entries())bends.set(trunk.parent,left+(right-left)*(index+1)/(peers.length+1));
  remaining=remaining.filter(t=>!bends.has(t.parent));
 }
 return bends;
}
function dependencyBends(positions,searching){
 const providers=new Map(),columns=new Map(),bends=new Map();
 for(const {kind,parent,child} of data.edges){
  if(kind!=='dependency'||!positions.has(parent)||!positions.has(child)||(!searching&&collapsed.has(parent)))continue;
  if(!providers.has(child))providers.set(child,new Set());
  providers.get(child).add(parent);
 }
 for(const [child,parents] of providers){
  const x=positions.get(child).x,key=JSON.stringify([...parents].sort());
  if(!columns.has(x))columns.set(x,new Map());
  const families=columns.get(x);
  if(!families.has(key))families.set(key,{parents,children:[]});
  families.get(key).children.push(child);
 }
 for(const [x,families] of columns){
  const spans=[...families.values()].map(({parents,children})=>{
   const heights=[...parents,...children].map(id=>{const p=positions.get(id);return p.y+p.height/2;});
   return {top:Math.min(...heights),bottom:Math.max(...heights),children};
  }).filter(({top,bottom})=>top<bottom).sort((a,b)=>a.top-b.top||a.bottom-b.bottom);
  const laneEnds=[];
  for(const span of spans){
   const free=laneEnds.findIndex(end=>end<span.top);
   span.lane=free<0?laneEnds.length:free;
   laneEnds[span.lane]=span.bottom;
  }
  for(const {children,lane} of spans){
   const bend=x-16-56*(lane+1)/(laneEnds.length+1);
   for(const child of children)bends.set(child,bend);
  }
 }
 return bends;
}
function dependencyPath(edge,positions,bend){
 const p=positions.get(edge.parent),q=positions.get(edge.child),sx=p.x+p.width,sy=p.y+p.height/2,tx=q.x,ty=q.y+q.height/2;
 bend=bend??tx-44;
 const obstacles=[...positions.entries()].filter(([id,p])=>id!==edge.parent&&id!==edge.child&&id!==edge.parent_container).map(([id,p])=>p),endpoints=[p,q];
 const segmentHits=new Map(),boxes=[...obstacles,...endpoints].map(box=>{const pad=endpoints.includes(box)?0:8;return [box.x-pad,box.x+box.width+pad,box.y-pad,box.y+box.height+pad];});
 function score(points){let hits=0,length=0;for(let i=1;i<points.length;i++){const [ax,ay]=points[i-1],[bx,by]=points[i],key=[Math.min(ax,bx),Math.min(ay,by),Math.max(ax,bx),Math.max(ay,by)].join(',');length+=Math.abs(ax-bx)+Math.abs(ay-by);if(!segmentHits.has(key)){let count=0;for(const [left,right,top,bottom] of boxes){if((ay===by&&top<ay&&ay<bottom&&Math.max(ax,bx)>left&&Math.min(ax,bx)<right)||(ax===bx&&left<ax&&ax<right&&Math.max(ay,by)>top&&Math.min(ay,by)<bottom))count++;}segmentHits.set(key,count);}hits+=segmentHits.get(key);}return [hits,length];}
 const direct=[[sx,sy],[bend,sy],[bend,ty],[tx,ty]];let points=direct;
 if(score(direct)[0]){const candidates=[direct],relevant=obstacles.filter(p=>p.x<tx&&p.x+p.width>sx),corridors=[sx+12,...[...new Set(relevant.map(p=>p.x+p.width+12))].sort((a,b)=>a-b)],lanes=[sy,ty,...[...relevant,...endpoints].flatMap(p=>[p.y-12,p.y+p.height+12])];
 for(const corridor of corridors)for(const lane of lanes)for(const terminal of [bend,tx-12])candidates.push([[sx,sy],[corridor,sy],[corridor,lane],[terminal,lane],[terminal,ty],[tx,ty]]);points=candidates.map(points=>({points,score:score(points)})).sort((a,b)=>a.score[0]-b.score[0]||a.score[1]-b.score[1])[0].points;}
 let path='M'+sx+' '+sy;for(let i=1;i<points.length;i++)path+=points[i-1][1]===points[i][1]?'H'+points[i][0]:'V'+points[i][1];return path;
}
function naturalCompare(left,right){
 const a=left.split(/([0-9]+)/),b=right.split(/([0-9]+)/);for(let i=0;i<Math.min(a.length,b.length);i++){
 const numericA=/^[0-9]+$/.test(a[i]),numericB=/^[0-9]+$/.test(b[i]);if(numericA!==numericB)return numericA?-1:1;
 if(numericA){const x=BigInt(a[i]),y=BigInt(b[i]);if(x!==y)return x<y?-1:1;}
 else{const x=a[i].toLowerCase(),y=b[i].toLowerCase();if(x!==y)return x<y?-1:1;}}
 return a.length-b.length;
}
function visiblePartitionRows(node,retained,collapsed){
 if(!retained&&collapsed.has(node.id))return [];
 return (node.partition_rows||[]).filter(row=>!retained||retained.has(row.id));
}
function nodeHeight(id,retained,collapsed){
 const node=byId.get(id),rows=node.partition_rows||[];
 let height=(!retained&&collapsed.has(id)?data.collapsedListHeights[id]:undefined)??data.nodeHeights[id];
 if(rows.length){const count=visiblePartitionRows(node,retained,collapsed).length;height+=-8-rows.length*c.partitionPitch+(count?8+count*c.partitionPitch:0);}
 return height;
}
function placeEmbedded(node,positions,retained,collapsed){
 const p=positions.get(node.id),placed=[],rows=visiblePartitionRows(node,retained,collapsed);if(!p)return placed;
 const offset=p.height-4-rows.length*c.partitionPitch;for(let i=0;i<rows.length;i++){const id=rows[i].id;positions.set(id,{x:p.x+10,y:p.y+offset+i*c.partitionPitch,width:p.width-20,height:c.partitionHeight});placed.push(id);}return placed;
}
function orphanAnchors(id,incoming,outgoing,positions){
 const consumers=outgoing.get(id)||[],anchors=new Set();
 for(const child of consumers){
  for(const peer of incoming.get(child))if(positions.has(peer))anchors.add(peer);
  if(byId.get(child).kind!=='physical_volume')continue;
  for(const vg of outgoing.get(child)||[]){
   for(const peer of incoming.get(vg)){
    if(peer===child||byId.get(peer).kind!=='physical_volume')continue;
    for(const block of incoming.get(peer)||[]){
     if(positions.has(block))anchors.add(byId.get(block).embedded_in||block);
    }
   }
  }
 }
 return [...anchors].sort();
}
function relayout(){
 const query=document.getElementById('search').value.trim().toLowerCase();let retained=null;
 if(query){retained=new Set();for(const n of data.nodes)if((n.label+' '+n.kind).toLowerCase().includes(query)){const pending=[n.id];while(pending.length){const id=pending.pop();if(retained.has(id))continue;retained.add(id);pending.push(...(predecessors.get(id)||[]));}}}
 const positions=new Map();let cursor=c.margin;
 function place(id,x){if(retained&&!retained.has(id))return [];const domainPadding=byId.get(id).kind==='pci_root'?26:0;const node=byId.get(id),parent=byId.get(node.parent),group=node.iommu_group.status==='known'?node.iommu_group.value:null,parentGroup=parent&&parent.iommu_group.status==='known'?parent.iommu_group.value:null,regionPadding=group!==null&&group!==parentGroup?16:0;cursor+=domainPadding+regionPadding;const start=cursor,descendants=[];const height=nodeHeight(id,retained,collapsed),width=data.nodeWidths[id];const cs=(children.get(id)||[]).filter(x=>!retained||retained.has(x));const shown=(!query&&collapsed.has(id))?[]:cs;
 const occupied=[];
 for(const child of shown){const edge=data.edges.find(e=>e.child===child);const members=place(child,x+width+data.edgeGaps[child]),memberSet=new Set(members),frames=data.hardwareFrames.filter(f=>f.members.every(id=>memberSet.has(id)));const bounds=()=>[...members.map(id=>positions.get(id)),...enclosureBounds(positions,frames).values()];const currentBounds=bounds();let shift=0;for(const a of occupied)for(const b of currentBounds)if(a.x<b.x+b.width&&b.x<a.x+a.width)shift=Math.max(shift,a.y+a.height+8-b.y);if(shift>0){for(const id of members)positions.get(id).y+=shift;cursor+=shift;}occupied.push(...bounds().map(b=>({...b})));descendants.push(...members);}let y;if(shown.length){const first=positions.get(shown[0]);y=first.y+(first.height-height)/2;}else{y=cursor;}if(y<start){const offset=start-y;for(const child of descendants)positions.get(child).y+=offset;cursor+=offset;y+=offset;}cursor=Math.max(cursor,y+height+c.rowGap)+domainPadding+regionPadding;
 positions.set(id,{x,y,width,height});const embedded=placeEmbedded(node,positions,retained,collapsed);return [...descendants,id,...embedded];}
 for(const root of children.get(null)||[])place(root,c.margin);
 if(!query&&!collapsed.size)for(const [id,p]of Object.entries(data.hardwarePositions))positions.set(id,{...p});
 const incoming=new Map(),outgoing=new Map();
 for(const e of data.edges)if(e.kind==='dependency'){
  if(!incoming.has(e.child))incoming.set(e.child,[]);
  if(!outgoing.has(e.parent))outgoing.set(e.parent,[]);
  incoming.get(e.child).push(e.parent);
  outgoing.get(e.parent).push(e.child);
 }
 const pending=new Map(data.nodes.filter(n=>n.software&&!n.embedded_in&&(!retained||retained.has(n.id))).map(n=>[n.id,n]));
 const titles=[...enclosureBounds(positions,data.hardwareFrames).entries()].map(([id,b])=>({x:b.titleX,y:b.titleY-16,width:Math.max(100,data.hardwareFrames.find(f=>f.id===id).label.length*7.3),height:20}));
 while(pending.size){
  let ready=[...pending.keys()].filter(id=>(incoming.get(id)||[]).every(p=>!pending.has(byId.get(p).embedded_in||p))).sort();if(!ready.length)break;
  const layer=[];
  for(const id of ready){const parents=incoming.get(id)||[];let visible=parents.filter(p=>positions.has(p)&&(query||!collapsed.has(p)));if(parents.length&&!visible.length)continue;
   if(!parents.length)visible=orphanAnchors(id,incoming,outgoing,positions);
   let x=parents.length?Math.max(c.margin-c.dependencyGap,...visible.map(p=>positions.get(p).x+positions.get(p).width))+c.dependencyGap:Math.max(c.margin,...visible.map(p=>positions.get(p).x));
   if(parents.length&&byId.get(id).kind==='physical_volume'){
    const blocks=visible.map(p=>positions.get(byId.get(p).embedded_in||p));
    x=Math.max(c.margin,...blocks.map(p=>p.x+Math.max(c.width+c.dependencyGap,p.width+c.pvClearance)));
   }
   const target=visible.length?visible.reduce((v,p)=>v+positions.get(p).y+positions.get(p).height/2,0)/visible.length-nodeHeight(id,retained,collapsed)/2:c.margin;layer.push({id,x,target});}
  const families=new Map();for(const item of layer){const providers=[...(incoming.get(item.id)||[])].sort(),key=JSON.stringify([item.x,providers.length?providers:[item.id]]);if(!families.has(key))families.set(key,[]);families.get(key).push(item.id);}
  layer.sort((a,b)=>a.target-b.target||(a.id<b.id?-1:a.id>b.id?1:0));
  for(const item of layer){const {id,target}=item;let x=item.x;const height=nodeHeight(id,retained,collapsed),width=data.nodeWidths[id];
   const obstacles=[...positions.values(),...titles].filter(p=>p.x<x+width+10&&p.x+p.width+10>x);
   const candidates=[Math.max(c.margin,target)];for(const p of obstacles)candidates.push(Math.max(c.margin,p.y-height-c.rowGap),p.y+p.height+c.rowGap);
   const free=candidates.filter(y=>obstacles.every(p=>y+height+10<=p.y||p.y+p.height+10<=y));free.sort((a,b)=>Math.abs(a-target)-Math.abs(b-target)||a-b);positions.set(id,{x,y:free[0],width,height});}
  const anchors=new Map(layer.map(item=>[item.id,item.target+nodeHeight(item.id,retained,collapsed)/2]));
  for(const family of families.values()){
   if(family.length===1){placeEmbedded(byId.get(family[0]),positions,retained,collapsed);continue;}
   family.sort((a,b)=>naturalCompare(byId.get(a).name,byId.get(b).name)||naturalCompare(byId.get(a).observations?.name||'',byId.get(b).observations?.name||'')||(a<b?-1:a>b?1:0));
   const offsets=new Map();let total=-c.rowGap;for(const id of family){offsets.set(id,total+c.rowGap);total+=nodeHeight(id,retained,collapsed)+c.rowGap;}
   const target=Math.max(c.margin,family.reduce((sum,id)=>sum+anchors.get(id),0)/family.length-total/2),members=new Set(family),obstacles=[...[...positions].filter(([id])=>!members.has(id)).map(([id,p])=>p),...titles],intervals=[];
   for(const id of family){const p=positions.get(id),offset=offsets.get(id);for(const box of obstacles)if(box.x<p.x+p.width+10&&box.x+box.width+10>p.x)intervals.push([box.y-offset-p.height-10,box.y+box.height+10-offset]);}
   intervals.sort((a,b)=>a[0]-b[0]||a[1]-b[1]);const merged=[];for(const [low,high]of intervals){if(merged.length&&low<merged[merged.length-1][1])merged[merged.length-1][1]=Math.max(high,merged[merged.length-1][1]);else merged.push([low,high]);}
   let top=target;for(const [low,high]of merged)if(low<top&&top<high){top=[high,...(low>=c.margin?[low]:[])].sort((a,b)=>Math.abs(a-target)-Math.abs(b-target)||a-b)[0];break;}
   for(const id of family){positions.get(id).y=top+offsets.get(id);placeEmbedded(byId.get(id),positions,retained,collapsed);}}
  for(const id of ready)pending.delete(id);}
 for(const [id,e]of nodeElements){const p=positions.get(id);e.style.display=p?'':'none';if(!p)continue;e.setAttribute('transform','translate('+p.x+' '+p.y+')');
 const shape=e.querySelector('.device-shape'),w=p.width,h=p.height;
 if(e.dataset.shape==='card')shape.setAttribute('points','0,0 '+(w-18)+',0 '+w+',18 '+w+','+h+' 0,'+h);
 else if(e.dataset.shape==='hexagon')shape.setAttribute('points','0,'+(h/2)+' 12,0 '+(w-12)+',0 '+w+','+(h/2)+' '+(w-12)+','+h+' 12,'+h);
 else shape.setAttribute('height',h);
 const open=!!query||!collapsed.has(id);
 if(id in data.collapsedListHeights)e.setAttribute('data-collapsed',String(!open));
 const toggle=e.querySelector('.toggle');if(toggle){toggle.setAttribute('aria-expanded',String(open));toggle.querySelector('text').textContent=open?'−':'+';}}
 const trunks=volumeGroupTrunks(positions,!!query),bends=dependencyBends(positions,!!query);
 for(const [index,edge] of data.edges.entries()){const e=edgeElements[index],p=positions.get(edge.parent),q=positions.get(edge.child);if(edge.kind==='containment'){e.style.display='none';continue;}const shown=p&&q&&(query||!collapsed.has(edge.parent));e.style.display=shown?'':'none';if(!shown)continue;
 const sx=p.x+p.width,sy=p.y+p.height/2,tx=q.x,ty=q.y+q.height/2,bend=sx+Math.min(24,(tx-sx)/3);
 const trunk=trunks.get(edge.parent)??bends.get(edge.child);
 e.querySelector('.link-stroke').setAttribute('d',edge.kind==='dependency'?dependencyPath(edge,positions,trunk):'M'+sx+' '+sy+'H'+bend+'V'+ty+'H'+tx);
 const label=e.querySelector('.edge-label');label.setAttribute('transform','translate('+(bend+8)+' '+(ty-10)+')');}
 const frameBounds=enclosureBounds(positions,data.frames);
 for(const frame of data.frames){const e=document.getElementById(frame.id),title=e.querySelector('text'),b=frameBounds.get(frame.id);e.style.display=b?'':'none';if(!b)continue;
 const rect=e.querySelector('rect');for(const k of ['x','y','width','height'])rect.setAttribute(k,b[k]);title.setAttribute('x',b.titleX);title.setAttribute('y',b.titleY);}

 dimensions={width:Math.max(700,...[...positions.values()].map(p=>p.x+p.width+c.margin)),height:Math.max(300,...[...positions.values()].map(p=>p.y+p.height+c.margin))};
 svg.setAttribute('viewBox','0 0 '+dimensions.width+' '+dimensions.height);svg.setAttribute('width',dimensions.width);svg.setAttribute('height',dimensions.height);resize();
}
function showDetails(id){const diagnostics=data.diagnostics.filter(d=>d.nodes.includes(id)||d.absent_target===id);const sources=[...new Set(diagnostics.map(d=>d.source))];const n=byId.get(id)||data.diagnosticTargets[id];document.getElementById('inspector-title').textContent=n.label;const reference=n.reference_to?byId.get(n.reference_to):undefined;document.getElementById('inspector-data').textContent=JSON.stringify({...n,connections:data.edges.filter(e=>e.child===id||e.parent===id),canonical_namespace:reference,diagnostics:diagnostics},null,2);const dialog=document.getElementById('inspector');const content=document.getElementById('inspector-data');content.scrollTop=0;
if(sources.length){const escape=text=>text.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');const needles=sources.map(source=>JSON.stringify(source).slice(1,-1));content.innerHTML=content.textContent.split('\\n').map(line=>needles.some(needle=>line.includes(needle))?'<mark>'+escape(line)+'</mark>':escape(line)).join('\\n');}
if(!dialog.open)dialog.showModal();if(sources.length)content.querySelector('mark')?.scrollIntoView({block:'center'});}
document.addEventListener('click',event=>{const link=event.target.closest('[data-detail-node]');if(link)showDetails(link.dataset.detailNode);});
svg.addEventListener('click',event=>{const toggle=event.target.closest('.toggle');if(toggle){const id=toggle.closest('.device-node').dataset.nodeId;collapsed.has(id)?collapsed.delete(id):collapsed.add(id);relayout();return;}const n=event.target.closest('.device-node');if(n)showDetails(n.dataset.nodeId);});
svg.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){const node=event.target.closest('.device-node');if(node){event.preventDefault();event.target.dispatchEvent(new MouseEvent('click',{bubbles:true}));}}});
document.getElementById('close-inspector').onclick=()=>document.getElementById('inspector').close();
document.getElementById('show-info').onclick=()=>document.getElementById('info').showModal();
document.getElementById('close-info').onclick=()=>document.getElementById('info').close();
for(const id of ['info','inspector']){const dialog=document.getElementById(id);let backdropDown=false;
 const outside=event=>{const r=dialog.getBoundingClientRect();return event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom;};
 dialog.addEventListener('pointerdown',event=>{backdropDown=event.target===dialog&&outside(event);});
 dialog.addEventListener('click',event=>{if(backdropDown&&event.target===dialog&&outside(event))dialog.close();backdropDown=false;});}

document.getElementById('search').addEventListener('input',event=>{if(event.target.value.trim()){if(saved===null)saved=new Set(collapsed);}else if(saved!==null){collapsed=saved;saved=null;}relayout();});
for(const [id,close]of [['expand',false],['collapse',true]])document.getElementById(id).onclick=()=>{document.getElementById('search').value='';saved=null;collapsed=new Set(close?data.nodes.filter(n=>(children.has(n.id)||n.id in data.collapsedListHeights||n.partition_rows?.length||data.edges.some(e=>e.kind==='dependency'&&e.parent===n.id))).map(n=>n.id):[]);relayout();};
document.getElementById('zoom-in').onclick=()=>{scale=Math.min(2,scale*1.25);resize();};
document.getElementById('zoom-out').onclick=()=>{scale=Math.max(.04,scale/1.25);resize();};
document.getElementById('fit').onclick=()=>{scale=Math.min(1,(viewport.clientWidth-16)/dimensions.width,(viewport.clientHeight-16)/dimensions.height);resize();viewport.scrollTo(0,0);};
let drag=null;viewport.addEventListener('pointerdown',event=>{if(event.target.closest('.device-node'))return;drag={x:event.clientX,y:event.clientY,left:viewport.scrollLeft,top:viewport.scrollTop};viewport.setPointerCapture(event.pointerId);});
viewport.addEventListener('pointermove',event=>{if(drag){viewport.scrollLeft=drag.left+drag.x-event.clientX;viewport.scrollTop=drag.top+drag.y-event.clientY;}});
viewport.addEventListener('pointerup',()=>drag=null);viewport.addEventListener('pointercancel',()=>drag=null);
relayout();
if(data.showInfo)document.getElementById('info').showModal();
"""


def render_html(view):
    esc = lambda text: html.escape(str(text), quote=True)
    capture = view["capture"]
    diagnostics = collection_diagnostics(view)
    detail_targets = diagnostic_targets(view, diagnostics)
    nodes = {n["id"]: n for n in view["nodes"]}
    color_groups = {n['id']: n['id'] for n in view['nodes'] if n.get('software') and n['kind'] != 'partition'}

    def color_group(ident):
        while color_groups[ident] != ident:
            color_groups[ident] = color_groups[color_groups[ident]]
            ident = color_groups[ident]
        return ident

    for edge in view['edges']:
        if (edge['kind'] == 'dependency' and edge['parent'] in color_groups
                and edge['child'] in color_groups):
            left, right = color_group(edge['parent']), color_group(edge['child'])
            color_groups[max(left, right)] = min(left, right)
    group_ids = {group: i for i, group in enumerate(sorted({color_group(ident) for ident in color_groups}))}
    color_ids = {ident: group_ids[color_group(ident)] for ident in color_groups}
    palette = [(f'hsl({(20 + i * 137.508) % 360:.1f},65%,35%)',
                f'hsl({(20 + i * 137.508) % 360:.1f},65%,94%)') for i in range(len(group_ids))]
    software_colors = {ident: palette[color_id] for ident, color_id in color_ids.items()}
    children = {e["parent"] for e in view["edges"]}
    collapsed_list_heights = {}
    positions = diagram_layout(view)
    frames = diagram_groups(view, positions)
    width = max(p["x"] + p["width"] for p in positions.values()) + DIAGRAM_MARGIN
    height = max(p["y"] + p["height"] for p in positions.values()) + DIAGRAM_MARGIN
    out = ['<!doctype html><html lang="en"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<title>I/O tree: ' + esc(capture["target"]) + '</title><style>' + CSS + '</style><body>',
           '<dialog id="info" aria-labelledby="info-title"><header class="popup-header"><h1 id="info-title">I/O tree: ' + esc(capture["target"]) + '</h1><button id="close-info" class="popup-close" aria-label="Close information">×</button></header>',
           '<div class="metadata">' + esc(capture["captured_at"]) + ' · ' + esc(capture["mode"]) + '</div>']
    if capture["effective_uid"] != 0:
        out.append('<p class="warning">' + ROOTLESS_WARNING + '</p>')
    if diagnostics:
        out.append('<section class="diagnostics" aria-label="Collection diagnostics"><h2>Collection diagnostics</h2>')
        identities = {**nodes, **detail_targets}
        messages = {(d['status'], ident) for d in diagnostics
                    for ident in (d['nodes'] or [d['absent_target']])}
        current_status = None
        for status, ident in sorted(messages, key=lambda item: (
                STATUS_TEXT[item[0]], natural(identities[item[1]]['name']), item[1] or '')):
            if status != current_status:
                if current_status is not None:
                    out.append('</ul>')
                out.append('<h3>' + esc(STATUS_TEXT[status]) + '</h3><ul>')
                current_status = status
            out.append('<li>')
            node = identities[ident]
            if ident in detail_targets:
                out.append('<s title="Node not in result">')
            suffix = ('' if ident in detail_targets
                      else diagnostic_identity(node))
            out.append('<button class="diagnostic-node" data-detail-node="' + esc(ident) + '">' + esc(device_type(node)[0] + ' · ' + node_title(node)) + '</button>' + (' ' + esc(suffix) if suffix else ''))
            if ident in detail_targets:
                out.append('</s>')
            out.append('</li>')
        out.append('</ul></section>')
    toolbar = '<div class="toolbar"><button id="show-info">Info</button><button id="expand">Expand all</button><button id="collapse">Collapse all</button><input id="search" type="search" aria-label="Search devices" placeholder="Search devices"><button id="zoom-out">− Zoom</button><span id="zoom-value">100%</span><button id="zoom-in">+ Zoom</button><button id="fit">Fit</button></div>'
    out.append('</dialog>')
    out.append(toolbar + '<div class="legend">PCI ▭ · USB ⬡ · storage ▱ &nbsp; Solid: physical · dotted: logical · color: current speed &nbsp; ')
    for rate in (1e6, 1e8, 1e9, 1e10, 1e11, 1e12):
        out.append('<span class="rate-key" style="color:' + speed_color(fact(rate)) + '">' + format_rate(fact(rate)) + '</span>')
    out.append('</div><div id="viewport"><svg id="diagram" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="I/O device topology" width="' + str(width) + '" height="' + str(height) + '" viewBox="0 0 ' + str(width) + ' ' + str(height) + '">')
    out.append('<g class="enclosures">')
    for frame in frames:
        b = frame["bounds"]
        out.append('<g id="' + frame["id"] + '" class="enclosure" data-group-kind="' + frame["kind"] + '"><rect x="' + str(b["x"]) + '" y="' + str(b["y"]) + '" width="' + str(b["width"]) + '" height="' + str(b["height"]) + '" rx="12" fill="' + frame["color"] + '" fill-opacity="0.035" stroke="' + frame["color"] + '" stroke-width="1.5"/><text class="frame-label" x="' + str(b['title_x']) + '" y="' + str(b['title_y']) + '" fill="' + frame['color'] + '">' + esc(frame['label']) + '</text></g>')
    out.append('</g><g class="connections">')
    virtual_edges = []
    trunks = volume_group_trunks(nodes, view['edges'], positions)
    bends = dependency_bends(positions, view['edges'])
    for edge_index, edge in enumerate(view["edges"]):
        edge_start = len(out)
        parent, child = nodes[edge["parent"]], nodes[edge["child"]]
        bend = trunks.get(parent['id'], bends.get(child['id']))
        geometry = (dependency_geometry(edge, positions, bend) if edge['kind'] == 'dependency'
                    else edge_geometry(positions[parent['id']], positions[child['id']]))
        out.append('<g class="edge" data-edge-id="' + str(edge_index) + '" data-parent="' + esc(parent["id"]) + '" data-child="' + esc(child["id"]) + '" data-edge-kind="' + edge["kind"] + '"' + (' style="display:none"' if edge['kind'] == 'containment' else '') + '>')
        dashed = ' stroke-dasharray="2 4"' if edge['kind'] != 'physical' or child.get('unconnected') else ''
        line_color = (software_colors.get(child['id'], (device_type(child)[2],))[0]
                      if edge['kind'] == 'dependency' else speed_color(edge['current_rate']))
        out.append('<path class="link-stroke" d="' + geometry['paths'][0] + '" fill="none" stroke="' + line_color + '" stroke-width="2"' + dashed + '/>')
        label = format_rate(edge['current_rate'])
        if edge['kind'] == 'physical' and child['kind'] == 'pci':
            label = native_rate(child) if 'inconsistent' not in edge else 'Unknown (ends disagree)'
        if 'display_mode' in edge:
            lines = [display_edge_label(edge)]
        elif 'tx_rate' in edge and 'rx_rate' in edge:
            lines = [directional_rate_label(edge)]
        elif (parent['kind'] == 'scsi_target' and child.get('transport') == 'SCSI'
              and edge['current_rate']['status'] != 'known'):
            lines = []
        else:
            lines = [] if edge['current_rate']['status'] == 'not_applicable' else textwrap.wrap(label, width=29, break_long_words=False, break_on_hyphens=False)
        out.append('<text class="edge-label" transform="translate(' + str(geometry["label_x"]) + ' ' + str(geometry["label_y"]) + ')">')
        for i, line in enumerate(lines):
            out.append('<tspan x="0" y="' + str((i - len(lines) + 1) * 12) + '">' + esc(line) + '</tspan>')
        out.append('</text></g>')
        if edge['kind'] == 'dependency':
            virtual_edges.extend(out[edge_start:])
            del out[edge_start:]
    out.append('</g><g class="devices">')
    for i, node in enumerate(view["nodes"]):
        p = positions[node["id"]]
        rows = device_content(node)['rows']
        list_rows = sum(row['kind'] in LIST_ROW_KINDS for row in rows)
        if list_rows:
            collapsed_list_heights[node['id']] = device_content(node, show_list=False)['height']
        can_collapse = node['id'] in children or list_rows > 0
        list_style = f' style="--list-offset:{-14 * list_rows}px"' if list_rows else ''
        badge, shape, outline = device_type(node)
        if node.get('embedded_in'):
            shape = 'rectangle'
        group = value(node["iommu_group"])
        background = '#fff' if group is None else f'hsl({group * 137.508 % 360:.1f},45%,92%)'
        if node['id'] in software_colors:
            outline, background = software_colors[node['id']]
        out.append('<g id="node-' + str(i) + '" class="device-node" role="button" tabindex="0" data-node-id="' + esc(node["id"]) + '" data-kind="' + node["kind"] + '" data-shape="' + shape + '"' + list_style + ' transform="translate(' + str(p["x"]) + ' ' + str(p["y"]) + ')"><title>' + esc(badge + ': ' + node["label"]) + '</title>')
        attrs = ' class="device-shape" fill="' + background + '" stroke="' + outline + '"'
        if node.get('software') or node.get('embedded_in') or node.get('unconnected'):
            attrs += ' stroke-dasharray="2 4"'
        w, h = p['width'], p['height']
        if shape == 'hexagon':
            out.append(f'<polygon points="0,{h/2} 12,0 {w-12},0 {w},{h/2} {w-12},{h} 12,{h}"' + attrs + '/>')
        elif shape == 'card':
            out.append(f'<polygon points="0,0 {w-18},0 {w},18 {w},{h} 0,{h}"' + attrs + '/>')
        else:
            radius = 0 if node.get('embedded_in') else 4 if shape == 'rectangle' else 14
            out.append(f'<rect width="{w}" height="{h}" rx="{radius}"' + attrs + '/>')
        if not node.get('embedded_in'):
            badge_width = min(180, max(40, len(badge) * 6.6))
            badge_fit = ' textLength="180" lengthAdjust="spacingAndGlyphs"' if len(badge) * 6.6 > 180 else ''
            out.append('<text x="14" y="19" font-size="11" font-weight="700" fill="' + outline + '"' + badge_fit + '>' + esc(badge) + '</text>')
            title = node_title(node)
            title_x = 14 + badge_width + 10
            title_width = w - title_x - (30 if can_collapse else 14)
            title_fit = (' textLength="' + str(title_width) + '" lengthAdjust="spacingAndGlyphs"') if len(title) * 6 > title_width else ''
            struck_through = node.get('missing_extent') or node.get('unconnected')
            decoration = ' text-decoration="line-through"' if struck_through else ''
            out.append('<text x="' + str(title_x) + '" y="19" font-size="10" fill="#334155"' + title_fit + decoration + '>' + esc(title) + '</text>')
        for row in rows:
            detail = row['text']
            summary = row['kind'] == 'summary'
            color = (outline if node.get('software') else speed_color(node['current_rate'])) if summary else '#475569'
            table = row['kind'] == 'dm-table'
            display = detail if summary or table or row['kind'] in ('block-summary', 'partition-summary', 'lvm-capacity') else textwrap.shorten(detail, width=51, placeholder='…')
            row_x = 6 if node.get('embedded_in') else 14
            table_style = (f' xml:space="preserve" textLength="{len(detail) * DM_TABLE_CHAR_WIDTH}"'
                           ' lengthAdjust="spacingAndGlyphs"' if table else '')
            list_attr = ' data-list-row=""' if row['kind'] in LIST_ROW_KINDS else ''
            out.append('<text class="' + row['kind'] + '" x="' + str(row_x) + '" y="' + str(row['y']) + '" font-size="' + ('12' if summary else '10') + '" fill="' + color + '"' + table_style + list_attr + '><title>' + esc(detail) + '</title>' + esc(display) + '</text>')
        if can_collapse:
            compact = bool(node.get('embedded_in'))
            cx, cy, radius = w - (11 if compact else 15), 11 if compact else 15, 7 if compact else 10
            out.append('<g class="toggle" role="button" tabindex="0" aria-label="Toggle branch" aria-expanded="true"><circle cx="' + str(cx) + '" cy="' + str(cy) + '" r="' + str(radius) + '" fill="white" stroke="' + outline + '"/><text x="' + str(cx) + '" y="' + str(cy + 4) + '" text-anchor="middle" font-size="' + ('12' if compact else '14') + '">−</text></g>')
        out.append('</g>')
    out.append('</g><g class="virtual-connections">')
    out.extend(virtual_edges)
    out.append('</g></svg></div><dialog id="inspector" aria-labelledby="inspector-title"><header class="popup-header"><h2 id="inspector-title"></h2><button id="close-inspector" class="popup-close" aria-label="Close device details">×</button></header><pre id="inspector-data"></pre></dialog>')
    payload = {'showInfo': capture['effective_uid'] != 0 or bool(diagnostics),
               'edgeGaps': {e['child']: edge_gap(e, nodes) for e in view['edges']},
               'nodeHeights': {n['id']: positions[n['id']]['height'] for n in view['nodes']},
               'collapsedListHeights': collapsed_list_heights,
               'nodeWidths': {n['id']: positions[n['id']]['width'] for n in view['nodes']}, 'nodes': view['nodes'], 'edges': view['edges'], 'frames': frames,
               'hardwareFrames': diagram_groups({'nodes': [n for n in view['nodes'] if not n.get('software')]}, positions),
               'hardwarePositions': {n['id']: positions[n['id']] for n in view['nodes'] if not n.get('software')}, 'diagnostics': diagnostics, 'diagnosticTargets': detail_targets,
               'constants': {'width': CARD_WIDTH, 'height': CARD_HEIGHT, 'gap': COLUMN_GAP,
                             'rowGap': ROW_GAP, 'margin': DIAGRAM_MARGIN, 'dependencyGap': DEPENDENCY_GAP,
                             'pvClearance': PV_CLEARANCE, 'partitionPitch': PARTITION_PITCH,
                             'partitionHeight': PARTITION_HEIGHT}}
    serialized = json.dumps(payload, ensure_ascii=True).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    out.append('<script id="diagram-data" type="application/json">' + serialized + '</script><script>' + JS + '</script></body></html>')
    return '\n'.join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate a Linux I/O tree or replayable raw capture.")
    parser.add_argument("--replay", metavar="FILE", help="replay a saved capture instead of collecting live data")
    parser.add_argument("--sysfs", metavar="DIR", help="sysfs mount point (default: discover from mountinfo)")
    parser.add_argument("--devtmpfs", metavar="DIR", help="device-node mount point (default: discover from mountinfo)")
    parser.add_argument("--udev", metavar="DIR", help="udev runtime directory (default: /run/udev)")
    parser.add_argument("--netns", metavar="DIR", help="named network namespace directory (default: /run/netns)")
    parser.add_argument("--system-bus", metavar="SOCKET", help="system D-Bus Unix socket path (default: DBUS_SYSTEM_BUS_ADDRESS, then /run/dbus/system_bus_socket)")
    parser.add_argument("--pci-ids", metavar="FILE", action="append",
                        help="ordered PCI ID database paths; first readable wins (repeatable)")
    parser.add_argument("--usb-ids", metavar="FILE", action="append",
                        help="ordered USB ID database paths; first readable wins (repeatable)")
    parser.add_argument("--target", metavar="TARGET", help="capture label (default: hostname, fallback: localhost)")
    parser.add_argument("--capture", action="store_true", help="output a raw JSON capture instead of HTML")
    parser.add_argument("--sanitize", action="store_true", help="replace device identifiers with generic values")
    args = parser.parse_args(argv)
    if args.replay and any(v is not None for v in (args.sysfs, args.devtmpfs, args.udev, args.netns,
                                                  args.system_bus, args.pci_ids, args.usb_ids)):
        parser.error("--replay cannot be combined with collection options")
    if not sys.platform.startswith("linux"):
        LOGGER.error("Linux is required")
        return 1
    try:
        if args.target is not None:
            validate_target(args.target)
        if args.replay:
            capture = decode_capture(Path(args.replay).read_text(encoding="utf-8"))
            if args.target is not None and args.target != capture['target']:
                raise ValueError('--target conflicts with saved capture identity')
        else:
            capture = validate_capture(collect(args.sysfs, args.pci_ids, args.usb_ids,
                                               target=args.target, devtmpfs=args.devtmpfs,
                                               netns=args.netns, system_bus=args.system_bus, udev=args.udev))
        if args.sanitize:
            capture = sanitize_capture(capture)
        if not args.capture:
            view = build_topology(capture)
            document = render_html(view)
            log_diagnostics(view)
        else:
            document = json.dumps(capture, indent=2, ensure_ascii=True)
            log_diagnostics({'capture': capture, 'facts': capture['facts'],
                             'collection_errors': capture['facts'].get('errors', [])},
                            details='capture')
        print(document)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        LOGGER.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    logging.basicConfig(format="%(levelname)s: %(message)s")
    raise SystemExit(main())
