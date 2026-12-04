"""Synthetic tests for iotree.py."""


import struct


def netlink_attr(kind, data):
    length = len(data) + 4
    return struct.pack('=HH', length, kind) + data + bytes((-length) % 4)
