#!/usr/bin/env python3
"""Regression tests for encoding CRIU images with pycriu."""

import unittest

from pycriu import images


class EmptyRepeatedFieldTests(unittest.TestCase):
    def assert_empty_field_matches_omitted(self, magic, entry, field):
        image = {"magic": magic, "entries": [entry]}
        expected = images.dumps(image)

        entry_with_empty_field = dict(entry, **{field: []})
        image_with_empty_field = {
            "magic": magic,
            "entries": [entry_with_empty_field],
        }
        self.assertEqual(images.dumps(image_with_empty_field), expected)

    def test_empty_scalar_field(self):
        entry = {
            "id": 1,
            "flags": 0,
            "pos": 0,
            "fown": dict(uid=0, euid=0, signum=0, pid_type=0, pid=0),
            "name": "/tmp/example",
        }
        self.assert_empty_field_matches_omitted("REG_FILES", entry, "build_id")

    def test_empty_message_field(self):
        self.assert_empty_field_matches_omitted("USERNS", {}, "uid_map")


if __name__ == "__main__":
    unittest.main()
