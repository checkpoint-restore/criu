#!/usr/bin/env python3
"""Check CRIT file-ID resolution using synthetic checkpoint images."""

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pycriu import images
from pycriu.images import fdinfo_pb2


def regular_file(file_id, name):
    return {
        "id": file_id,
        "name": name,
        "flags": 0,
        "pos": 0,
        "fown": dict(uid=0, euid=0, signum=0, pid_type=0, pid=0),
    }


class ExploreFdsTests(unittest.TestCase):
    def write_image(self, name, magic, entries):
        with (self.image_dir / name).open("wb") as stream:
            images.dump(dict(magic=magic, entries=entries), stream)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.image_dir = Path(scratch.name)
        self.write_image("pstree.img", "PSTREE", [
            dict(pid=101, ppid=0, pgid=101, sid=101, threads=[101]),
        ])
        self.write_image("ids-101.img", "IDS", [
            dict(vm_id=1, files_id=1, fs_id=1, sighand_id=1),
        ])
        self.write_image("fs-101.img", "FS", [dict(cwd_id=1, root_id=1)])

    def assert_fds(self, ids, expected, root):
        self.write_image("fdinfo-1.img", "FDINFO", [
            dict(id=file_id, flags=0, type="REG", fd=fd)
            for fd, file_id in enumerate(ids, 3)
        ])
        result = subprocess.run(
            [sys.executable, "-m", "crit", "x", str(self.image_dir), "fds"],
            capture_output=True, text=True, check=True, timeout=15,
        )

        lines = ["101"] + [
            f"\t{fd:7d}: {name}" for fd, name in enumerate(expected, 3)
        ]
        lines.extend(f"\t{label:>7}: {root}" for label in ("cwd", "root"))
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout, "\n".join(lines) + "\n")

    def write_legacy_files(self):
        self.write_image("reg-files.img", "REG_FILES", [
            regular_file(1, "/legacy-root"),
            regular_file(2, "/legacy-two"),
            regular_file(3, "/legacy-three"),
        ])

    def test_modern_lookup_and_legacy_fallback(self):
        self.write_legacy_files()
        self.write_image("files.img", "FILES", [
            dict(id=1, type="REG", reg=regular_file(1, "/first")),
            dict(id=1, type="REG", reg=regular_file(1, "/duplicate")),
            dict(id=2, type="REG"),
            dict(id=5, type="REG", reg=regular_file(5, "/modern-five")),
        ])
        self.assert_fds(
            [5, 1, 2, 3, 4, 1],
            ["/modern-five", "/first", "unknown path", "/legacy-three",
             "unknown path", "/first"],
            "/first",
        )

    def write_files_with_missing_id(self):
        self.write_image("files.img", "FILES", [
            dict(id=1, type="REG", reg=regular_file(1, "/first")),
        ])
        # The normal encoder requires an ID, so append a partial record.
        entry = fdinfo_pb2.file_entry(type=fdinfo_pb2.REG)
        payload = entry.SerializePartialToString()
        with (self.image_dir / "files.img").open("ab") as stream:
            stream.write(struct.pack("i", len(payload)))
            stream.write(payload)

    def test_skip_record_without_id(self):
        self.write_files_with_missing_id()
        self.write_legacy_files()
        self.assert_fds([1, 2], ["/first", "/legacy-two"], "/first")

    def test_empty_modern_image(self):
        self.write_legacy_files()
        self.write_image("files.img", "FILES", [])
        self.assert_fds([2, 4], ["/legacy-two", "unknown path"], "/legacy-root")

    def test_missing_modern_image(self):
        self.write_legacy_files()
        self.assert_fds([2, 4], ["/legacy-two", "unknown path"], "/legacy-root")

    def test_unreadable_modern_image(self):
        self.write_legacy_files()
        (self.image_dir / "files.img").write_bytes(b"invalid image")
        self.assert_fds([2, 4], ["/legacy-two", "unknown path"], "/legacy-root")


if __name__ == "__main__":
    unittest.main()
