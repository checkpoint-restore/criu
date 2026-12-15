#!/usr/bin/env python3
"""Check coredump page offsets and memory bytes with synthetic images."""

import tempfile
import unittest
from pathlib import Path

from criu_coredump.coredump import PAGESIZE, coredump_generator
from pycriu import images


def extent(start, count, **fields):
    return dict(vaddr=start * PAGESIZE, compat_nr_pages=count, **fields)


def page(number):
    return bytes([number]) * PAGESIZE


class PageLookupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.generator = coredump_generator()
        self.generator._imgs_dir = directory.name
        self.generator.pagemaps = {}
        self.generator.pstree = {}

    def write_pages(self, pid, extents, payload):
        with (self.directory / f"pagemap-{pid}.img").open("wb") as stream:
            images.dump(
                dict(magic="PAGEMAP", entries=[dict(pages_id=pid), *extents]), stream
            )
        (self.directory / f"pages-{pid}.img").write_bytes(payload)
        self.generator.pagemaps[pid] = self.generator._img_open_and_strip(
            "pagemap", pid=pid
        )

    def test_extent_boundaries_and_gaps(self):
        # The boundary and second extent offset must use nr_pages.
        self.write_pages(
            1,
            [extent(4, 3, nr_pages=2), extent(9, 2)],
            page(41) + page(42) + page(91) + page(92),
        )
        for index, expected in (
            (3, None),
            (4, page(41)),
            (5, page(42)),
            (6, None),
            (8, None),
            (9, page(91)),
            (10, page(92)),
            (11, None),
        ):
            with self.subTest(index=index):
                self.assertEqual(self.generator._get_page(1, index), expected)

    def test_misaligned_extent_does_not_match(self):
        entry = extent(4, 1)
        entry["vaddr"] += 1
        self.write_pages(1, [entry, extent(8, 1)], page(41) + page(81))
        self.assertIsNone(self.generator._get_page(1, 4))
        self.assertIsNone(self.generator._get_page(1, 5))
        self.assertEqual(self.generator._get_page(1, 8), page(81))

    def test_parent_extent_followed_by_local_extent(self):
        self.write_pages(1, [extent(4, 1)], page(41))
        # Preserve the reader's existing offset accounting for a skipped
        # legacy parent extent. The first two payload slots are sentinels.
        self.write_pages(
            2,
            [extent(4, 2, in_parent=True), extent(9, 1)],
            page(99) + page(98) + page(92),
        )
        self.generator.pstree[2] = {"ppid": 1}
        self.assertEqual(self.generator._get_page(2, 4), page(41))
        self.assertIsNone(self.generator._get_page(2, 5))
        self.assertEqual(self.generator._get_page(2, 9), page(92))

    def test_partial_and_gapped_memory_chunk(self):
        self.write_pages(
            1, [extent(4, 2), extent(7, 1)], page(41) + page(42) + page(71)
        )
        start = 4 * PAGESIZE + 13
        size = 3 * PAGESIZE - 13 + 29
        vma = {"start": start, "flags": 0, "status": 0}
        expected = page(41)[13:] + page(42) + bytes(PAGESIZE) + page(71)[:29]
        self.assertEqual(self.generator._gen_mem_chunk(1, vma, size), expected)


if __name__ == "__main__":
    unittest.main()
