#!/usr/bin/env python3

import contextlib
import io
import os
import tempfile

import pycriu
from crit import __main__ as crit_main


PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
PE_PARENT = 1 << 0
PE_PRESENT = 1 << 2
BASE = 0x100000


def page(fill):
    return bytes([fill]) * PAGE_SIZE


def entry(index, nr_pages, flags):
    return {
        "vaddr": BASE + index * PAGE_SIZE,
        "compat_nr_pages": nr_pages,
        "nr_pages": nr_pages,
        "flags": flags,
    }


def write_image(directory, name, image):
    with open(os.path.join(directory, name), "wb") as image_file:
        pycriu.images.dump(image, image_file)


def snapshot(directory, entries, payload, parent=None, compress=None):
    os.mkdir(directory)
    inventory = {"img_version": 2}
    if compress is not None:
        inventory.update(img_version=3, compress=compress)
    write_image(directory, "inventory.img",
                {"magic": "INVENTORY", "entries": [inventory]})
    write_image(directory, "pagemap-1.img",
                {"magic": "PAGEMAP", "entries": [{"pages_id": 1}] + entries})
    with open(os.path.join(directory, "pages-1.img"), "wb") as pages:
        pages.write(payload)
    with open(os.path.join(directory, "core-1.img"), "wb") as core:
        core.write(b"core")
    if parent is not None:
        os.symlink(os.path.join("..", os.path.basename(parent)),
                   os.path.join(directory, "parent"))


def merge(source, output):
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr), \
            contextlib.redirect_stdout(io.StringIO()):
        status = crit_main.merge_cmd({"dir": source, "out": output})
    return status, stderr.getvalue()


def merged_images(directory):
    with open(os.path.join(directory, "pagemap-1.img"), "rb") as image_file:
        entries = pycriu.images.load(image_file)["entries"][1:]
    with open(os.path.join(directory, "pages-1.img"), "rb") as pages:
        return entries, pages.read()


def read_bytes(path):
    with open(path, "rb") as source:
        return source.read()


def leftovers(root):
    return [name for name in os.listdir(root) if "crit-merge" in name]


def test_parent_pages_are_inlined():
    with tempfile.TemporaryDirectory(dir=".") as root:
        parent, child, out = (os.path.join(root, n) for n in ("1", "2", "out"))
        snapshot(parent, [entry(0, 2, PE_PRESENT), entry(2, 1, PE_PRESENT)],
                 page(0x41) + page(0x42) + page(0x43))
        snapshot(child, [entry(0, 1, PE_PRESENT), entry(1, 2, PE_PARENT)],
                 page(0x5A), parent=parent)

        status, stderr = merge(child, out)

        assert status == 0, stderr
        entries, payload = merged_images(out)
        assert [e["flags"] for e in entries] == [PE_PRESENT, PE_PRESENT]
        assert payload == page(0x5A) + page(0x42) + page(0x43)
        assert not os.path.lexists(os.path.join(out, "parent"))
        assert read_bytes(os.path.join(out, "core-1.img")) == b"core"


def test_parent_references_are_followed_recursively():
    with tempfile.TemporaryDirectory(dir=".") as root:
        grand, parent, child, out = (os.path.join(root, n)
                                     for n in ("1", "2", "3", "out"))
        snapshot(grand, [entry(0, 3, PE_PRESENT)],
                 page(0x30) + page(0x31) + page(0x32))
        snapshot(parent, [entry(0, 1, PE_PRESENT), entry(1, 2, PE_PARENT)],
                 page(0x50), parent=grand)
        snapshot(child, [entry(0, 3, PE_PARENT)], b"", parent=parent)

        status, stderr = merge(child, out)

        assert status == 0, stderr
        entries, payload = merged_images(out)
        assert [(e["nr_pages"], e["flags"]) for e in entries] == [(3, PE_PRESENT)]
        assert payload == page(0x50) + page(0x31) + page(0x32)


def test_parent_cycle_is_rejected():
    with tempfile.TemporaryDirectory(dir=".") as root:
        first, second, out = (os.path.join(root, n) for n in ("a", "b", "out"))
        snapshot(first, [entry(0, 1, PE_PARENT)], b"", parent=second)
        snapshot(second, [entry(0, 1, PE_PARENT)], b"", parent=first)

        status, stderr = merge(first, out)

        assert status == 1
        assert "cycle" in stderr
        assert not os.path.lexists(out)
        assert leftovers(root) == []


def test_missing_parent_range_leaves_no_output():
    with tempfile.TemporaryDirectory(dir=".") as root:
        parent, child, out = (os.path.join(root, n) for n in ("1", "2", "out"))
        snapshot(parent, [entry(0, 1, PE_PRESENT)], page(0x41))
        snapshot(child, [entry(4, 1, PE_PARENT)], b"", parent=parent)

        status, stderr = merge(child, out)

        assert status == 1
        assert "no pagemap entry" in stderr
        assert not os.path.lexists(out)
        assert leftovers(root) == []


def test_compressed_chain_is_rejected():
    with tempfile.TemporaryDirectory(dir=".") as root:
        parent, child, out = (os.path.join(root, n) for n in ("1", "2", "out"))
        snapshot(parent, [entry(0, 1, PE_PRESENT)], page(0x41), compress=1)
        snapshot(child, [entry(0, 1, PE_PARENT)], b"", parent=parent)

        status, stderr = merge(child, out)

        assert status == 1
        assert "crit decompress" in stderr


def test_existing_output_is_rejected():
    with tempfile.TemporaryDirectory(dir=".") as root:
        child, out = os.path.join(root, "1"), os.path.join(root, "out")
        snapshot(child, [entry(0, 1, PE_PRESENT)], page(0x41))
        os.mkdir(out)

        status, stderr = merge(child, out)

        assert status == 1
        assert "already exists" in stderr


def main():
    test_parent_pages_are_inlined()
    test_parent_references_are_followed_recursively()
    test_parent_cycle_is_rejected()
    test_missing_parent_range_leaves_no_output()
    test_compressed_chain_is_rejected()
    test_existing_output_is_rejected()
    print("PASS: crit merge")


if __name__ == "__main__":
    main()
