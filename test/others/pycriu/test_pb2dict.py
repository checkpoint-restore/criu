#!/usr/bin/env python3
import io
import os
import socket
import sys
import unittest
from ipaddress import IPv4Address, IPv6Address

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
LIB_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "../../../lib"))
if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)

from pycriu import images  # noqa: E402
from pycriu.images import inventory_pb2  # noqa: E402
from pycriu.images import pb2dict  # noqa: E402
from pycriu.images import pstree_pb2  # noqa: E402
from pycriu.images import sk_inet_pb2  # noqa: E402


class Dict2PbTests(unittest.TestCase):
    def test_empty_repeated_scalar_field(self):
        pb = pb2dict.dict2pb(
            {"pid": 10, "ppid": 1, "pgid": 10, "sid": 10, "threads": []},
            pstree_pb2.pstree_entry(),
        )
        self.assertEqual(pb.pid, 10)
        self.assertEqual(list(pb.threads), [])

    def test_empty_repeated_ip_field(self):
        pb = pb2dict.dict2pb(
            {
                "id": 1,
                "ino": 2,
                "family": 2,
                "type": 1,
                "proto": 6,
                "state": 10,
                "src_port": 80,
                "dst_port": 0,
                "flags": 0,
                "backlog": 0,
                "src_addr": [],
                "dst_addr": [],
            },
            sk_inet_pb2.inet_sk_entry(),
        )
        self.assertEqual(list(pb.src_addr), [])
        self.assertEqual(list(pb.dst_addr), [])

    def test_optional_submessage_with_empty_repeated_field(self):
        pb = pb2dict.dict2pb(
            {
                "img_version": 2,
                "plugins_entry": {"plugins": []},
            },
            inventory_pb2.inventory_entry(),
        )
        self.assertTrue(pb.HasField("plugins_entry"))
        self.assertEqual(list(pb.plugins_entry.plugins), [])

    def test_non_empty_ip_fields(self):
        pb = pb2dict.dict2pb(
            {
                "id": 1,
                "ino": 2,
                "family": 10,
                "type": 1,
                "proto": 6,
                "state": 1,
                "src_port": 443,
                "dst_port": 50000,
                "flags": 0,
                "backlog": 0,
                "src_addr": ["127.0.0.1"],
                "dst_addr": ["::1"],
            },
            sk_inet_pb2.inet_sk_entry(),
        )
        self.assertEqual(
            list(pb.src_addr),
            [socket.htonl(int(IPv4Address("127.0.0.1")))],
        )
        expected_v6 = int(IPv6Address("::1"))
        self.assertEqual(
            list(pb.dst_addr),
            [
                socket.htonl((expected_v6 >> (32 * 3)) & 0xFFFFFFFF),
                socket.htonl((expected_v6 >> (32 * 2)) & 0xFFFFFFFF),
                socket.htonl((expected_v6 >> (32 * 1)) & 0xFFFFFFFF),
                socket.htonl(expected_v6 & 0xFFFFFFFF),
            ],
        )

    def test_image_dump_and_load_with_empty_repeated_field(self):
        buf = io.BytesIO()
        images.dump(
            {
                "magic": "PSTREE",
                "entries": [
                    {"pid": 42, "ppid": 0, "pgid": 42, "sid": 42, "threads": []},
                ],
            },
            buf,
        )
        buf.seek(0)
        loaded = images.load(buf)
        self.assertEqual(loaded["magic"], "PSTREE")
        self.assertEqual(loaded["entries"][0]["pid"], 42)
        self.assertNotIn("threads", loaded["entries"][0])


if __name__ == "__main__":
    unittest.main()
