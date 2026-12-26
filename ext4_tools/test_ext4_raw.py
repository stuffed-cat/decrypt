"""Self-tests for ext4_raw.py.

All images are tiny synthetic ext3 (1 KiB blocks, ext2-style indirect block
mapping) and ext4 (4 KiB blocks, 64-bit group descriptors, extent trees)
filesystems built in memory below.  The only external input is the existing
debug superblock sample, used solely to check magic/checksum parsing and the
``probe=`` constructor path.  No real disk, device or PG data is opened.

Run:  python -m unittest -v test_ext4_raw
"""

import io
import os
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ext4_raw as e4

HERE = Path(__file__).resolve().parent
DEBUG_SB_SAMPLE = HERE.parents[1] / "raw_metadata" / "gl_test_ext4super.bin"
BS4 = 4096
BS1 = 1024


def fill(byte, n):
    return bytes((byte,)) * n


def mk_sb(bs, blocks, inodes, blocks_per_group, inodes_per_group, *,
          inode_size=256, first_data=0, compat=0, incompat=0, ro=0,
          desc_size=32, journal_inum=0, label=b"selftest"):
    sb = bytearray(1024)
    for off, fmt, val in (
            (0x0, "<I", inodes), (0x4, "<I", blocks),
            (0xC, "<I", 1), (0x10, "<I", 1), (0x14, "<I", first_data),
            (0x18, "<I", {1024: 0, 2048: 1, 4096: 2}[bs]),
            (0x1C, "<I", {1024: 0, 2048: 1, 4096: 2}[bs]),
            (0x20, "<I", blocks_per_group), (0x24, "<I", blocks_per_group),
            (0x28, "<I", inodes_per_group), (0x38, "<H", 0xEF53),
            (0x3A, "<H", 1), (0x3C, "<H", 1),
            (0x48, "<I", 0), (0x4C, "<I", 1), (0x54, "<I", 11),
            (0x58, "<H", inode_size), (0x5C, "<I", compat),
            (0x60, "<I", incompat), (0x64, "<I", ro), (0xFE, "<H", desc_size),
            (0xE0, "<I", journal_inum), (0x15C, "<H", 32), (0x15E, "<H", 32)):
        struct.pack_into(fmt, sb, off, val)
    sb[0x68:0x78] = bytes(range(16))
    sb[0x78:0x78 + len(label)] = label
    return bytes(sb)


def mk_inode(mode, size, *, links=1, flags=0, iblock=b"\x00" * 60,
             inode_size=256, blocks_512=0, extra_isize=32,
             uid=1000, gid=1001, dtime=0):
    assert len(iblock) == 60
    raw = bytearray(inode_size)
    struct.pack_into("<HHIIII", raw, 0, mode, uid & 0xFFFF, size & 0xFFFFFFFF,
                     111, 222, 333)
    struct.pack_into("<I", raw, 0x14, dtime)
    struct.pack_into("<HHII", raw, 0x18, gid & 0xFFFF, links,
                     blocks_512 & 0xFFFFFFFF, flags)
    raw[0x28:0x64] = iblock
    struct.pack_into("<I", raw, 0x64, 0x12345678)
    struct.pack_into("<I", raw, 0x6C, (size >> 32) & 0xFFFFFFFF)
    if inode_size > 128:
        struct.pack_into("<H", raw, 0x74, (blocks_512 >> 32) & 0xFFFF)
        struct.pack_into("<HHH", raw, 0x78, (uid >> 16) & 0xFFFF,
                         (gid >> 16) & 0xFFFF, 0)
        struct.pack_into("<H", raw, 0x80, extra_isize)
    return raw


def mk_dir_block(bs, entries, filetype=True):
    """entries: (inode, name, file_type); last record fills the block."""
    buf = bytearray(bs)
    off = 0
    for idx, (ino, name, ftype) in enumerate(entries):
        name = name.encode() if isinstance(name, str) else name
        need = 8 + ((len(name) + 3) & ~3)
        rec_len = bs - off if idx == len(entries) - 1 else need
        assert need <= rec_len and rec_len % 4 == 0 and rec_len <= 0xFFFF
        if filetype:
            struct.pack_into("<IHBB", buf, off, ino, rec_len, len(name), ftype)
        else:
            struct.pack_into("<IHH", buf, off, ino, rec_len, len(name))
        buf[off + 8:off + 8 + len(name)] = name
        off += rec_len
    assert off == bs
    return bytes(buf)


def extent_leaf(logical, length, phys, written=True):
    return struct.pack("<IHHI", logical, length if written else 0x8000 + length,
                       (phys >> 32) & 0xFFFF, phys & 0xFFFFFFFF)


def extent_index(logical, child):
    return struct.pack("<IIHH", logical, child & 0xFFFFFFFF,
                       (child >> 32) & 0xFFFF, 0)


def extent_header(entries, max_entries, depth):
    return struct.pack("<HHHHI", 0xF30A, len(entries), max_entries, depth, 0)


def extent_root(entries, depth):
    raw = extent_header(entries, 4, depth) + b"".join(entries)
    assert len(raw) <= 60
    return raw.ljust(60, b"\x00")


def extent_node(bs, entries, depth, max_entries=None):
    if max_entries is None:
        max_entries = (bs - 12) // 12
    raw = extent_header(entries, max_entries, depth) + b"".join(entries)
    assert len(raw) <= bs
    return raw.ljust(bs, b"\x00")


class Image:
    def __init__(self, bs, blocks):
        self.bs = bs
        self.blocks = blocks
        self.data = bytearray(bs * blocks)
        self.calls = []

    def clone(self):
        other = Image(self.bs, self.blocks)
        other.data[:] = self.data
        return other

    def put(self, block, payload):
        assert 0 <= block < self.blocks and len(payload) <= self.bs
        self.data[block * self.bs:block * self.bs + len(payload)] = payload

    def block(self, block):
        return bytes(self.data[block * self.bs:(block + 1) * self.bs])

    def callback(self, missing=()):
        missing = set(missing)

        def cb(n):
            self.calls.append(n)
            if n in missing or not 0 <= n < self.blocks:
                return None
            return bytes(self.data[n * self.bs:(n + 1) * self.bs])
        return cb


# ---------------------------------------------------------------------------
# Synthetic ext3: 1 KiB blocks, 128-byte inodes, indirect block pointers,
# an internal JBD2 journal, symlinks, a subdirectory and a directory cycle.
# ---------------------------------------------------------------------------
def build_ext3():
    img = Image(BS1, 64)
    sb = mk_sb(BS1, 64, 16, 64, 16, inode_size=128, first_data=1,
               compat=0x4, incompat=0x2, label=b"SYNTH-EXT3", journal_inum=8)
    img.put(1, sb)
    desc = bytearray(32)
    struct.pack_into("<IIIHHH", desc, 0, 3, 4, 5, 60, 16, 3)
    img.put(2, desc)
    info = {"sb": sb, "cursor": 10, "journal_block": 9}

    def inode_put(ino, raw):
        off = 5 * BS1 + (ino - 1) * 128
        img.data[off:off + 128] = raw

    def alloc(payload=None):
        no = info["cursor"]
        info["cursor"] += 1
        assert no < 64
        if payload is not None:
            img.put(no, payload)
        return no

    root_entries = [(2, ".", 2), (2, "..", 2), (3, "small.txt", 1),
                    (4, "sparse.bin", 1), (5, "link_fast", 7),
                    (6, "link_slow", 7), (9, "sub", 2), (11, "loop", 7),
                    (2, "circle", 2)]
    sub_entries = [(9, ".", 2), (2, "..", 2), (10, "nested.txt", 1)]
    img.put(7, mk_dir_block(BS1, root_entries))
    img.put(8, mk_dir_block(BS1, sub_entries))
    inode_put(2, mk_inode(0x41ED, BS1, links=3, iblock=struct.pack("<15I", 7, *([0] * 14)), inode_size=128, blocks_512=2))
    inode_put(9, mk_inode(0x41ED, BS1, links=2, iblock=struct.pack("<15I", 8, *([0] * 14)), inode_size=128, blocks_512=2))

    # Small file: direct block, sparse hole, direct block, partial last block.
    d_hello = alloc(b"hello ext3\n")
    d_tail = alloc(b"TAIL")
    ptr3 = struct.pack("<15I", d_hello, 0, d_tail, *([0] * 12))
    size3 = 2 * BS1 + 4
    inode_put(3, mk_inode(0x81A4, size3, flags=0, iblock=ptr3, inode_size=128, blocks_512=6))
    info.update(small_text=b"hello ext3\n" + fill(0, BS1 - 11) + fill(0, BS1) + b"TAIL",
                small_phys=(d_hello, d_tail))

    # Large sparse file: direct + single + double + triple indirect pointers.
    P = BS1 // 4
    direct0 = alloc(fill(0x61, BS1))
    direct2 = alloc(fill(0x62, BS1))
    single_data0 = alloc(fill(0x73, BS1))
    single_data5 = alloc(fill(0x75, BS1))
    arr = [0] * P
    arr[0], arr[5] = single_data0, single_data5
    single_blk = alloc(struct.pack("<%dI" % P, *arr))

    double_data0 = alloc(fill(0x64, BS1))
    double_data2 = alloc(fill(0x66, BS1))
    arr = [0] * P
    arr[0], arr[2] = double_data0, double_data2
    single2_blk = alloc(struct.pack("<%dI" % P, *arr))
    arr = [0] * P
    arr[0] = single2_blk
    double_blk = alloc(struct.pack("<%dI" % P, *arr))

    triple_data0 = alloc(fill(0x54, BS1))
    triple_data3 = alloc(fill(0x53, BS1))
    arr = [0] * P
    arr[0], arr[3] = triple_data0, triple_data3
    single3_blk = alloc(struct.pack("<%dI" % P, *arr))
    arr = [0] * P
    arr[0] = single3_blk
    double3_blk = alloc(struct.pack("<%dI" % P, *arr))
    arr = [0] * P
    arr[0] = double3_blk
    triple_blk = alloc(struct.pack("<%dI" % P, *arr))
    double_base = 12 + P
    triple_base = 12 + P + P * P
    size4 = (triple_base + 4) * BS1
    pointers = [direct0, 0, direct2] + [0] * 9 + [single_blk, double_blk, triple_blk]
    assert len(pointers) == 15
    inode_put(4, mk_inode(0x81A4, size4, flags=0, iblock=struct.pack("<15I", *pointers),
                          inode_size=128, blocks_512=40))
    info.update(indirect={
        "direct0": direct0, "direct2": direct2,
        "single": (single_blk, single_data0, single_data5),
        "double": (double_blk, single2_blk, double_data0, double_data2, double_base),
        "triple": (triple_blk, double3_blk, single3_blk, triple_data0, triple_data3, triple_base),
    }, sparse_size=size4)

    # Fast and slow symlinks.
    inode_put(5, mk_inode(0xA1FF, len(b"small.txt"), links=1, iblock=b"small.txt".ljust(60, b"\x00"), inode_size=128))
    slow_target = (b"./" * 28) + b"sub/nested.txt"
    assert len(slow_target) > 60
    slow_blk = alloc(slow_target)
    inode_put(6, mk_inode(0xA1FF, len(slow_target), links=1,
                          iblock=struct.pack("<15I", slow_blk, *([0] * 14)), inode_size=128, blocks_512=2))
    info["slow_target"] = slow_target
    # Self-referential fast symlink for loop detection.
    inode_put(11, mk_inode(0xA1FF, 4, links=1, iblock=b"loop".ljust(60, b"\x00"), inode_size=128))
    # Nested file.
    nested_blk = alloc(b"nested payload\n")
    inode_put(10, mk_inode(0x81A4, 15, flags=0,
                           iblock=struct.pack("<15I", nested_blk, *([0] * 14)), inode_size=128, blocks_512=2))
    info["nested_block"] = nested_blk

    # Internal JBD2 v2 superblock in inode 8 (big-endian fields).
    jraw = bytearray(BS1)
    struct.pack_into(">12I", jraw, 0, 0xC03B3998, 4, 0x11223344, 4096, 8192, 1,
                     0x55667788, 0, 0, 0, 0, 0)
    img.put(9, jraw)
    inode_put(8, mk_inode(0x8180, BS1, links=1, iblock=struct.pack("<15I", 9, *([0] * 14)),
                          inode_size=128, blocks_512=2))
    return img, info


# ---------------------------------------------------------------------------
# Synthetic ext4: 4 KiB blocks, 32 inodes * 256 bytes, 64-byte descriptors,
# extent leaves/indexes, inline file, htree directory, sparse/unwritten data.
# ---------------------------------------------------------------------------
def build_ext4():
    img = Image(BS4, 128)
    compat = 0x20                                  # dir_index
    incompat = 0x2 | 0x40 | 0x80 | 0x200 | 0x8000  # filetype,extents,64bit,flex_bg,inline_data
    ro = 0x1 | 0x2 | 0x8 | 0x20 | 0x40             # sparse_super,large_file,huge_file,dir_nlink,extra_isize
    sb = mk_sb(BS4, 128, 32, 128, 32, inode_size=256, compat=compat,
               incompat=incompat, ro=ro, desc_size=64, label=b"SYNTH-EXT4")
    img.data[1024:2048] = sb
    desc = bytearray(64)
    struct.pack_into("<IIIHHH", desc, 0, 2, 3, 4, 120, 16, 5)
    img.put(1, desc)
    info = {"cursor": 6, "sb": sb}

    def inode_put(ino, raw):
        off = 4 * BS4 + (ino - 1) * 256
        assert len(raw) == 256 and off + 256 <= img.blocks * BS4
        img.data[off:off + 256] = raw

    def alloc(payload=None):
        no = info["cursor"]
        info["cursor"] += 1
        assert no < 128
        if payload is not None:
            img.put(no, payload)
        return no

    def small(ino, text, flags=0x80000):
        phys = alloc(text.ljust(BS4, b"\x00"))
        ib = extent_root([extent_leaf(0, 1, phys)], 0) if flags else b"\x00" * 60
        inode_put(ino, mk_inode(0x81A4, len(text), flags=flags, iblock=ib, blocks_512=8))
        return phys

    # inode 3: depth-0 extent file with written, hole, unwritten, stored-zero and partial tail blocks.
    a0 = alloc(fill(0x41, BS4))
    a1 = alloc(fill(0x42, BS4))
    b0 = alloc(fill(0xEE, BS4))
    b1 = alloc(fill(0xED, BS4))
    c0 = alloc(fill(0, BS4))
    d0 = alloc(fill(0x44, BS4))
    exts3 = [extent_leaf(0, 2, a0, True), extent_leaf(3, 2, b0, False),
             extent_leaf(5, 1, c0, True), extent_leaf(6, 1, d0, True)]
    size3 = 6 * BS4 + 123
    inode_put(3, mk_inode(0x81A4, size3, flags=0x80000,
                          iblock=extent_root(exts3, 0), blocks_512=22))
    expected3 = (b"A" * BS4 + b"B" * BS4 + fill(0, BS4) + fill(0, 2 * BS4) +
                 fill(0, BS4) + b"D" * 123)
    info.update(ext3={"a0": a0, "a1": a1, "b0": b0, "b1": b1, "c0": c0, "d0": d0,
                      "size": size3, "expected": expected3})

    # inode 4: depth-1 extent tree with two leaves.
    def data(byte):
        return fill(byte, BS4)

    t0 = alloc(data(0x51))
    t2 = alloc(data(0x52))
    t3 = alloc(data(0x53))       # physically contiguous with t2, mapped as one extent
    t10 = alloc(data(0x61))
    t12 = alloc(data(0xCC))      # stale bytes under an unwritten extent
    leaf1 = alloc(extent_node(BS4, [extent_leaf(0, 1, t0), extent_leaf(4, 2, t2)], 0))
    leaf2 = alloc(extent_node(BS4, [extent_leaf(10, 1, t10), extent_leaf(12, 1, t12, False)], 0))
    size4 = 12 * BS4 + 50
    root4 = extent_root([extent_index(0, leaf1), extent_index(10, leaf2)], 1)
    inode_put(4, mk_inode(0x81A4, size4, flags=0x80000, iblock=root4, blocks_512=44))
    info.update(ext4={"t0": t0, "t2": t2, "t3": t3, "t10": t10, "t12": t12,
                      "leaf1": leaf1, "leaf2": leaf2, "size": size4})

    # inode 5: inline file: first 60 bytes in i_block, the rest in system.data.
    inline_data = b"inline ext4 payload: " + bytes(range(64))
    assert len(inline_data) > 60
    head, tail = inline_data[:60], inline_data[60:]
    raw5 = bytearray(mk_inode(0x81A4, len(inline_data), flags=0x10000000,
                              iblock=head, blocks_512=0))
    base = 0x80 + 32
    struct.pack_into("<I", raw5, base, 0xEA020000)
    # e_value_offs is relative to IFIRST(header) = base + 4; the value follows entry+name.
    struct.pack_into("<BBHIII", raw5, base + 4, 4, 7, 20, 0, len(tail), 0)
    raw5[base + 20:base + 24] = b"data"
    raw5[base + 24:base + 24 + len(tail)] = tail
    inode_put(5, bytes(raw5))
    info["inline"] = inline_data

    # inode 6: htree directory stored in 4 blocks: root, interior dx node, 2 leaves.
    h0 = alloc()
    h1 = alloc()
    h2 = alloc()
    h3 = alloc()
    rootdir = bytearray(mk_dir_block(BS4, [(6, ".", 2), (2, "..", 2)]))
    struct.pack_into("<IBBBB", rootdir, 24, 0, 1, 8, 1, 0)
    struct.pack_into("<HHI", rootdir, 32, 510, 1, h1)
    img.put(h0, rootdir)
    dxnode = bytearray(BS4)
    struct.pack_into("<IHBBHHI", dxnode, 0, 0, BS4, 0, 0, 509, 2, 0)
    struct.pack_into("<II", dxnode, 16, 0xABCD0001, h2)
    struct.pack_into("<II", dxnode, 24, 0xABCD0002, h3)
    img.put(h1, dxnode)
    img.put(h2, mk_dir_block(BS4, [(10, "alpha.txt", 1), (11, "beta.txt", 1)]))
    img.put(h3, mk_dir_block(BS4, [(12, "gamma.txt", 1), (17, "omega.txt", 1)]))
    inode_put(6, mk_inode(0x41ED, 4 * BS4, links=2, flags=0x80000 | 0x1000,
                          iblock=extent_root([extent_leaf(0, 4, h0)], 0), blocks_512=32))
    info["htree"] = (h0, h1, h2, h3)

    # inode 7: depth-2 extent tree (root -> internal -> leaves).
    d0a = alloc(data(0x71))
    d2a = alloc(data(0x72))
    d15 = alloc(data(0x73))
    dl1 = alloc(extent_node(BS4, [extent_leaf(0, 1, d0a), extent_leaf(2, 1, d2a)], 0))
    dl2 = alloc(extent_node(BS4, [extent_leaf(15, 1, d15)], 0))
    dn = alloc(extent_node(BS4, [extent_index(0, dl1), extent_index(15, dl2)], 1))
    size7 = 15 * BS4 + 77
    inode_put(7, mk_inode(0x81A4, size7, links=2, flags=0x80000,
                          iblock=extent_root([extent_index(0, dn)], 2), blocks_512=26))
    info["deep"] = {"d0": d0a, "d2": d2a, "d15": d15, "leaves": (dl1, dl2), "node": dn, "size": size7}

    # Small files linked from the indexed dir; inode 17 also exercises the 2nd inode-table block.
    small(10, b"alpha\n")
    small(11, b"beta\n")
    small(12, b"gamma\n")
    small(17, b"omega\n")
    small(14, b"zlast!")

    # inode 13: fast symlink to "extents.bin".
    inode_put(13, mk_inode(0xA1FF, 11, links=1, iblock=b"extents.bin".ljust(60, b"\x00"), blocks_512=0))

    # inode 2: two-block linear root directory.
    r0 = alloc(mk_dir_block(BS4, [(2, ".", 2), (2, "..", 2), (3, "extents.bin", 1),
                                  (4, "treed.bin", 1), (5, "inline.txt", 1),
                                  (6, "indexed", 2), (7, "deep.bin", 1),
                                  (13, "fastlink", 7)]))
    r1 = alloc(mk_dir_block(BS4, [(7, "deep2.txt", 1), (14, "zlast", 1)]))
    inode_put(2, mk_inode(0x41ED, 2 * BS4, links=4, flags=0x80000,
                          iblock=extent_root([extent_leaf(0, 2, r0)], 0), blocks_512=16))
    info["root"] = (r0, r1)
    assert info["cursor"] < 128
    return img, info


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ext3, cls.i3 = build_ext3()
        cls.ext4, cls.i4 = build_ext4()

    def setUp(self):
        # Fresh objects per test: several tests replace fs.callback to simulate loss.
        self.ext3.calls = []
        self.ext4.calls = []
        self.fs3 = e4.Ext4FS(self.ext3.callback())
        self.fs4 = e4.Ext4FS(self.ext4.callback())


class TestSuperblock(Base):
    def test_crc32c_standard_check_value(self):
        self.assertEqual(e4.crc32c(0xFFFFFFFF, b"123456789") ^ 0xFFFFFFFF, 0xE3069283)

    def test_synthetic_superblocks(self):
        sb3 = self.fs3.sb
        self.assertEqual((sb3.magic, sb3.block_size, sb3.blocks_count, sb3.inode_size, sb3.desc_size),
                         (0xEF53, 1024, 64, 128, 32))
        self.assertEqual(sb3.gdt_start_block, 2)
        self.assertFalse(sb3.has_extents)
        self.assertTrue(sb3.has_journal)
        sb4 = self.fs4.sb
        self.assertEqual((sb4.magic, sb4.block_size, sb4.blocks_count, sb4.inode_size, sb4.desc_size),
                         (0xEF53, 4096, 128, 256, 64))
        self.assertEqual(sb4.gdt_start_block, 1)
        self.assertEqual(sb4.num_groups, 1)
        self.assertTrue(sb4.has_64bit and sb4.has_extents and sb4.has_large_dir is False)
        self.assertTrue(sb4.has_inline_data and sb4.has_dir_index)
        self.assertEqual(sb4.volume_name, "SYNTH-EXT4")
        self.assertIsNone(sb4.superblock_checksum_valid)
        self.assertEqual(sb4.unsupported_incompat, ())
        self.assertIn("extents", self.fs4.describe())

    def test_bad_superblock_inputs(self):
        with self.assertRaises(e4.BadSuperblockError):
            e4.parse_superblock(b"\x00" * 4096)
        with self.assertRaises(e4.BadSuperblockError):
            e4.parse_superblock(b"\x53\xef")
        with self.assertRaises(TypeError):
            e4.parse_superblock("not bytes")
        with self.assertRaises(e4.BadSuperblockError):
            e4.Ext4FS(lambda n: None)
        with self.assertRaises(TypeError):
            e4.Ext4FS("not callable")

    def test_probe_kwarg_and_1k_standalone_probe(self):
        # Regression: supplying probe= used to leave local 'first' unbound.
        calls = []
        fs = e4.Ext4FS(lambda n: calls.append(n), probe=self.i4["sb"])
        self.assertEqual(fs.block_size, 4096)
        self.assertEqual(calls, [])              # lazy: constructor does not read via callback
        self.assertEqual(fs.sb.volume_name, "SYNTH-EXT4")
        fs1 = e4.Ext4FS(lambda n: calls.append(n), probe=self.i3["sb"])
        self.assertEqual(fs1.block_size, 1024)
        self.assertEqual(calls, [])

    def test_1k_filesystem_probe_from_callback(self):
        self.assertIn(1, self.ext3.calls)        # superblock was found in block 1
        self.assertEqual(self.fs3.block_size, 1024)
        self.assertEqual(self.fs3.raw_block(0), fill(0, BS1))
        with self.assertRaises(e4.BadSuperblockError):
            e4.Ext4FS(self.ext3.callback(), block_size_hint=4096)

    def test_unsupported_features_rejected_unless_explicit(self):
        sb = bytearray(self.i4["sb"])
        struct.pack_into("<I", sb, 0x60, struct.unpack_from("<I", sb, 0x60)[0] | 0x1)  # compression
        with self.assertRaises(e4.UnsupportedFilesystemError):
            e4.Ext4FS(lambda n: None, probe=bytes(sb))
        fs = e4.Ext4FS(lambda n: None, probe=bytes(sb), allow_unsupported_features=True)
        self.assertIn("compression", fs.unsupported_features)
        with self.assertRaises(e4.UnsupportedFilesystemError):
            e4.Ext4FS(lambda n: bytes(self.ext4.data[n * BS4:(n + 1) * BS4]) if abs(n) < 128 else None, probe=bytes(sb))

    @unittest.skipUnless(DEBUG_SB_SAMPLE.is_file(), "debug superblock sample not present")
    def test_existing_debug_sample_magic_only_and_probe(self):
        raw = DEBUG_SB_SAMPLE.read_bytes()
        self.assertEqual(struct.unpack_from("<H", raw, 0x438)[0], 0xEF53)
        sb = e4.parse_superblock(raw)
        self.assertEqual(sb.block_size, 4096)
        self.assertTrue(sb.superblock_checksum_valid)
        self.assertEqual(sb.superblock_checksum_valid, True)
        self.assertEqual(e4.parse_superblock(raw[1024:2048]).uuid, sb.uuid)
        fs = e4.Ext4FS(lambda n: None, probe=raw)
        self.assertEqual((fs.block_size, fs.sb.magic), (4096, 0xEF53))


class TestExt3IndirectAndPaths(Base):
    def test_ext2_style_inode_and_unallocated(self):
        ino = self.fs3.get_inode(3)
        self.assertEqual((ino.ino, ino.file_type, ino.size, ino.mode, ino.extra_isize),
                         (3, "file", 2 * BS1 + 4, 0x81A4, 0))
        self.assertTrue(ino.is_regular and not ino.uses_extents)
        self.assertFalse(ino.deleted)
        with self.assertRaises(e4.InodeNotAllocatedError):
            self.fs3.get_inode(12)
        for bad in (0, -1, 17, True):
            with self.assertRaises(e4.InodeError):
                self.fs3.get_inode(bad)
        with self.assertRaises(e4.ExtentError):
            self.fs3.extent_runs(ino)

    def test_small_file_direct_hole_and_reads(self):
        exp = self.i3["small_text"]
        self.assertEqual(self.fs3.read_file_range(3), exp)
        self.assertEqual(self.fs3.read_file_range("/small.txt", 3, 17), exp[3:20])
        self.assertEqual(self.fs3.read_file_range(3, BS1 - 2, 8), fill(0, 8))
        self.assertEqual(self.fs3.read_file_range(3, len(exp) + 10, 5), b"")
        self.assertEqual(self.fs3.read_file_range(3, 0, 0), b"")
        runs = list(self.fs3.iter_mapped_runs(3))
        self.assertEqual([(r.logical_block, r.length_blocks, r.state, r.physical_block) for r in runs],
                         [(0, 1, "written", self.i3["small_phys"][0]), (1, 1, "hole", None),
                          (2, 1, "written", self.i3["small_phys"][1])])
        self.assertIsNone(self.fs3.map_logical_block(3, 3))
        with self.assertRaises(ValueError):
            self.fs3.map_logical_block(3, -1)
        chunks = list(self.fs3.iter_file_chunks(3, max_hole_chunk=BS1))
        self.assertEqual([c.kind for c in chunks], ["data", "hole", "data"])
        self.assertEqual(b"".join(c.data for c in chunks), exp)

    def test_single_double_triple_indirect_mapping(self):
        fs = self.fs3
        ind = self.i3["indirect"]
        d0, d2 = ind["direct0"], ind["direct2"]
        sblk, s0, s5 = ind["single"]
        dblk, s2blk, dd0, dd2, dbase = ind["double"]
        tblk, d3blk, s3blk, tt0, tt3, tbase = ind["triple"]
        self.assertEqual((sblk, dblk), (ind["single"][0], ind["double"][0]))
        cases = {0: ("written", d0), 1: ("hole", None), 2: ("written", d2), 3: ("hole", None),
                 11: ("hole", None), 12: ("written", s0), 13: ("hole", None),
                 16: ("hole", None), 17: ("written", s5), 18: ("hole", None),
                 267: ("hole", None), 268: ("written", dd0), 269: ("hole", None),
                 270: ("written", dd2), 271: ("hole", None), 523: ("hole", None),
                 524: ("hole", None), tbase - 2: ("hole", None),
                 tbase - 1: ("hole", None), tbase: ("written", tt0),
                 tbase + 1: ("hole", None), tbase + 2: ("hole", None),
                 tbase + 3: ("written", tt3)}
        for lb, (state, phys) in cases.items():
            m = fs.map_logical_block(4, lb)
            self.assertIsNotNone(m, msg="logical block %d" % lb)
            self.assertEqual((m.logical_block, m.length_blocks, m.state, m.physical_block),
                             (lb, 1, state, phys), msg="logical block %d" % lb)
        self.assertIsNone(fs.map_logical_block(4, tbase + 4))
        # Runs must tile the file exactly, with no logical gap or overlap.
        runs = list(fs.iter_mapped_runs(4))
        cursor = 0
        written = []
        for r in runs:
            self.assertEqual(r.logical_block, cursor)
            self.assertIn(r.state, ("written", "hole"))
            if r.state == "written":
                written.append((r.logical_block, r.length_blocks, r.physical_block))
            cursor += r.length_blocks
        self.assertEqual(cursor, tbase + 4)
        self.assertEqual(sum(n for _, n, _ in written), 8)
        self.assertEqual(sorted(written), sorted([(0, 1, d0), (2, 1, d2), (12, 1, s0),
                                                  (17, 1, s5), (dbase, 1, dd0),
                                                  (dbase + 2, 1, dd2), (tbase, 1, tt0),
                                                  (tbase + 3, 1, tt3)]))
        exp = fill(0x54, BS1) + fill(0, 2 * BS1) + fill(0x53, BS1)
        self.assertEqual(fs.read_file_range(4, tbase * BS1, 4 * BS1), exp)
        chunks = list(fs.iter_file_chunks(4, start=tbase * BS1, end=(tbase + 4) * BS1))
        self.assertEqual([(c.offset, c.length, c.kind) for c in chunks],
                         [(tbase * BS1, BS1, "data"), ((tbase + 1) * BS1, 2 * BS1, "hole"),
                          ((tbase + 3) * BS1, BS1, "data")])
        # Holes in the middle of the double-indirect region merge across pointer boundaries.
        m = fs.map_logical_block(4, dbase + 255)
        self.assertEqual((m.state, m.physical_block), ("hole", None))
        self.assertEqual(fs.read_file_range(4, (dbase + 2) * BS1, 2 * BS1), fill(0x66, BS1) + fill(0, BS1))

    def test_journal_info_v2(self):
        j = self.fs3.journal_info()
        self.assertTrue(j.present)
        self.assertEqual((j.inode, j.magic, j.block_type, j.journal_block_size, j.sequence,
                          j.maxlen, j.first, j.start, j.errno, j.feature_compat),
                         (8, 0xC03B3998, 4, 4096, 0x11223344, 8192, 1, 0, 0, 0))
        self.assertIn("replay not implemented", j.reason)
        self.assertFalse(self.fs4.journal_info().present)
        # Only detection: the debug sample advertises needs_recovery but construction succeeds.
        if DEBUG_SB_SAMPLE.is_file():
            fs = e4.Ext4FS(lambda n: None, probe=DEBUG_SB_SAMPLE.read_bytes())
            self.assertTrue(fs.sb.needs_recovery)
            self.assertTrue(fs.sb.has_journal)

    def test_read_dir_resolve_and_symlinks(self):
        fs = self.fs3
        root = fs.read_dir(2)
        self.assertEqual(root.issues, [])
        self.assertEqual([e.name for e in root.entries],
                         [".", "..", "small.txt", "sparse.bin", "link_fast", "link_slow", "sub", "loop", "circle"])
        self.assertEqual(len(root), 9)
        self.assertEqual(root[2].inode, 3)
        self.assertEqual(fs.read_dir("/sub")[0].name, ".")
        self.assertEqual(fs.resolve("/"), 2)
        self.assertEqual(fs.resolve("."), 2)
        self.assertEqual(fs.resolve(""), 2)
        self.assertEqual(fs.resolve("/small.txt"), 3)
        self.assertEqual(fs.resolve("small.txt"), 3)
        self.assertEqual(fs.resolve("sub/nested.txt"), 10)
        self.assertEqual(fs.resolve("/sub/./nested.txt"), 10)
        self.assertEqual(fs.resolve("nested.txt", dir_ino=9), 10)
        self.assertEqual(fs.resolve("../small.txt", dir_ino=9), 3)
        self.assertEqual(fs.resolve("../../small.txt", dir_ino=9), 3)
        self.assertEqual(fs.resolve("/sub/../small.txt"), 3)
        self.assertEqual(fs.resolve("/link_fast"), 3)
        self.assertEqual(fs.resolve("/link_fast", follow_final_symlink=False), 5)
        self.assertEqual(fs.lstat("/link_fast").ino, 5)
        self.assertTrue(fs.lstat("/link_fast").is_symlink)
        self.assertEqual(fs.stat("/link_fast").ino, 3)
        # Slow symlink target is >60 bytes, starts with many "./" components and ends at sub/nested.txt.
        self.assertEqual(fs.resolve("/link_slow"), 10)
        self.assertEqual(fs.stat("/link_slow").ino, 10)
        self.assertEqual(fs.readlink("/link_fast"), b"small.txt")
        self.assertEqual(fs.readlink(6), self.i3["slow_target"])
        self.assertEqual(fs.read_file_range(6), self.i3["slow_target"])
        self.assertEqual(fs.readlink("/link_slow"), self.i3["slow_target"])
        with self.assertRaises(e4.NotASymlinkError):
            fs.readlink("/small.txt")
        with self.assertRaises(e4.PathNotFoundError):
            fs.resolve("/nope")
        with self.assertRaises(e4.PathNotFoundError):
            fs.resolve("/sub/nope")
        with self.assertRaises(e4.Ext4NotADirectoryError):
            fs.resolve("/small.txt/child")
        with self.assertRaises(e4.Ext4NotADirectoryError):
            fs.resolve("/small.txt/")
        with self.assertRaises(e4.Ext4NotADirectoryError):
            fs.read_dir(3)
        with self.assertRaises(e4.Ext4NotADirectoryError):
            fs.read_dir("/small.txt")
        with self.assertRaises(e4.SymlinkLoopError):
            fs.resolve("/loop")
        self.assertEqual(fs.resolve("/loop", follow_final_symlink=False), 11)
        with self.assertRaises(ValueError):
            fs.resolve("/a\x00b")
        with self.assertRaises(TypeError):
            fs.resolve(123)
        self.assertEqual(fs.resolve(b"/sub/nested.txt"), 10)

    def test_walk_depth_errors_and_cycle(self):
        fs = self.fs3
        errs = []
        got = list(fs.walk(2, errors=errs))
        self.assertEqual([w.path for w in got],
                         ["/small.txt", "/sparse.bin", "/link_fast", "/link_slow", "/sub",
                          "/loop", "/circle", "/sub/nested.txt"])
        self.assertEqual({w.path: w.depth for w in got}["/sub/nested.txt"], 2)
        self.assertEqual({w.path: w.depth for w in got}["/small.txt"], 1)
        subent = next(w for w in got if w.path == "/sub")
        self.assertEqual((subent.ino, subent.parent_ino, subent.file_type), (9, 2, 2))
        self.assertIsNotNone(subent.inode)
        self.assertEqual([i.kind for i in errs], ["directory_cycle"])
        self.assertEqual((errs[0].inode, errs[0].path), (2, "/circle"))
        shallow = list(fs.walk("/", max_depth=1))
        self.assertEqual(len(shallow), 7)
        self.assertNotIn("/sub/nested.txt", [w.path for w in shallow])
        self.assertEqual(list(fs.walk(2, max_depth=0)), [])
        nested = list(fs.walk("/sub"))
        self.assertEqual([(w.path, w.depth) for w in nested], [("/sub/nested.txt", 1)])
        with self.assertRaises(e4.CorruptMetadataError):
            list(fs.walk(2, on_error="raise"))
        with self.assertRaises(e4.Ext4NotADirectoryError):
            list(fs.walk("/small.txt"))
        with self.assertRaises(e4.PathNotFoundError):
            list(fs.walk("/does-not-exist"))
        with self.assertRaises(ValueError):
            list(fs.walk(2, on_error="ignore"))
        with self.assertRaises(ValueError):
            list(fs.walk(2, max_depth=-1))
        self.assertEqual(list(fs.walk(9))[0].path, "/#9/nested.txt")


class TestExt4Files(Base):
    def runs(self, ino):
        return [(r.logical_block, r.length_blocks, r.state, r.physical_block)
                for r in self.fs4.iter_mapped_runs(ino)]

    def test_root_directory_and_walk(self):
        fs = self.fs4
        root = fs.read_dir(2)
        self.assertEqual(root.issues, [])
        self.assertEqual([e.name for e in root.entries],
                         [".", "..", "extents.bin", "treed.bin", "inline.txt", "indexed",
                          "deep.bin", "fastlink", "deep2.txt", "zlast"])
        self.assertEqual((root.entries[2].block, root.entries[2].file_type),
                         (self.i4["root"][0], 1))
        self.assertEqual(root.entries[8].block, self.i4["root"][1])
        self.assertEqual(fs.resolve("/zlast"), 14)
        self.assertEqual(fs.resolve("deep2.txt"), 7)
        self.assertEqual(fs.read_file_range("/zlast"), b"zlast!")
        errs = []
        walked = list(fs.walk(2, errors=errs))
        self.assertEqual(errs, [])
        self.assertEqual([w.path for w in walked],
                         ["/extents.bin", "/treed.bin", "/inline.txt", "/indexed", "/deep.bin",
                          "/fastlink", "/deep2.txt", "/zlast", "/indexed/alpha.txt",
                          "/indexed/beta.txt", "/indexed/gamma.txt", "/indexed/omega.txt"])
        self.assertEqual(next(w for w in walked if w.path == "/indexed/omega.txt").ino, 17)
        self.assertEqual(len(list(fs.walk(2, max_depth=1))), 8)
        self.assertEqual([w.path for w in fs.walk("/indexed")],
                         ["/indexed/alpha.txt", "/indexed/beta.txt", "/indexed/gamma.txt", "/indexed/omega.txt"])
        self.assertEqual(fs.read_file_range("/indexed/omega.txt"), b"omega\n")
        self.assertEqual(fs.open_file("/fastlink").read(), self.i4["ext3"]["expected"])
        self.assertEqual(fs.open_file(13).read(), b"extents.bin")   # inode number: symlink itself
        self.assertEqual(fs.readlink("/fastlink"), b"extents.bin")
        self.assertEqual(fs.resolve("/fastlink"), 3)
        self.assertEqual(fs.read_file_range("/extents.bin"), self.i4["ext3"]["expected"])

    def test_extent_depth0_runs_and_states(self):
        fs = self.fs4
        x = self.i4["ext3"]
        runs = self.runs(3)
        self.assertEqual(runs, [(0, 2, "written", x["a0"]), (2, 1, "hole", None),
                                (3, 2, "unwritten", x["b0"]), (5, 1, "written", x["c0"]),
                                (6, 1, "written", x["d0"])])
        exts = fs.extents(3)
        self.assertEqual([(e.logical_block, e.length_blocks, e.physical_block, e.initialized) for e in exts],
                         [(0, 2, x["a0"], True), (3, 2, x["b0"], False),
                          (5, 1, x["c0"], True), (6, 1, x["d0"], True)])
        raw_runs = fs.extent_runs(3)
        self.assertEqual(raw_runs[1].ee_len, 0x8002)
        self.assertEqual((raw_runs[1].initialized, raw_runs[1].length_blocks), (False, 2))
        self.assertTrue(exts[1].unwritten)
        for lb, state, phys in [(0, "written", x["a0"]), (1, "written", x["a0"] + 1),
                                (2, "hole", None), (3, "unwritten", x["b0"]),
                                (4, "unwritten", x["b0"] + 1), (5, "written", x["c0"]),
                                (6, "written", x["d0"])]:
            m = fs.map_logical_block(3, lb)
            self.assertEqual((m.logical_block, m.length_blocks, m.state, m.physical_block),
                             (lb, 1, state, phys))
        self.assertIsNone(fs.map_logical_block(3, 7))
        with self.assertRaises(e4.ExtentError):
            fs.extent_runs(5)

    def test_extent_depth1_and_depth2_trees(self):
        fs = self.fs4
        t = self.i4["ext4"]
        self.assertEqual(self.runs(4), [(0, 1, "written", t["t0"]), (1, 3, "hole", None),
                                        (4, 2, "written", t["t2"]), (6, 4, "hole", None),
                                        (10, 1, "written", t["t10"]), (11, 1, "hole", None),
                                        (12, 1, "unwritten", t["t12"])])
        self.assertEqual(fs.read_file_range(4, 0, BS4), fill(0x51, BS4))
        self.assertEqual(fs.read_file_range(4, BS4, BS4), fill(0, BS4))
        self.assertEqual(fs.read_file_range(4, 4 * BS4, BS4), fill(0x52, BS4))
        self.assertEqual(fs.read_file_range(4, 11 * BS4, 2 * BS4), fill(0, BS4 + 50))
        self.assertEqual(fs.read_file_range(4, 12 * BS4), fill(0, 50))  # stale 0xCC must not leak
        self.assertEqual(fs.read_file_range(4, 10 * BS4, 1), b"a")
        self.assertEqual([(e.logical_block, e.length_blocks, e.initialized) for e in fs.extents(4)],
                         [(0, 1, True), (4, 2, True), (10, 1, True), (12, 1, False)])
        d = self.i4["deep"]
        self.assertEqual(self.runs(7), [(0, 1, "written", d["d0"]), (1, 1, "hole", None),
                                        (2, 1, "written", d["d2"]), (3, 12, "hole", None),
                                        (15, 1, "written", d["d15"])])
        self.assertEqual(fs.read_file_range(7), fill(0x71, BS4) + fill(0, BS4) + fill(0x72, BS4) +
                         fill(0, 12 * BS4) + fill(0x73, 77))
        self.assertEqual([r.logical_block for r in fs.extent_runs(7)], [0, 2, 15])
        self.assertEqual(fs.read_file_range("/deep2.txt", 15 * BS4, 77), fill(0x73, 77))

    def test_inline_file(self):
        fs = self.fs4
        ino = fs.get_inode(5)
        self.assertTrue(ino.is_inline_data)
        self.assertEqual(ino.size, len(self.i4["inline"]))
        self.assertEqual(fs.read_file_range("/inline.txt"), self.i4["inline"])
        self.assertEqual(fs.read_file_range("/inline.txt", 55, 20), self.i4["inline"][55:75])
        # map_logical_block / iter_mapped_runs accept an inode number or Inode (not a path).
        self.assertIsNone(fs.map_logical_block(5, 0))
        with self.assertRaises(e4.ExtentError):
            list(fs.iter_mapped_runs(5))
        chunks = list(fs.iter_file_chunks("/inline.txt"))
        self.assertEqual([(c.offset, c.kind, c.length) for c in chunks],
                         [(0, "inline", len(self.i4["inline"]))])
        self.assertEqual(fs.open_file("/inline.txt").read(), self.i4["inline"])

    def test_read_file_range_validation(self):
        fs = self.fs4
        for kwargs in ({"offset": -1}, {"length": -1}, {"offset": True}, {"length": False},
                       {"offset": "0"}, {"offset": 0, "missing": "include"}):
            with self.assertRaises(ValueError, msg=repr(kwargs)):
                fs.read_file_range(3, **kwargs)
        with self.assertRaises(TypeError):
            fs.read_file_range(object())
        with self.assertRaises(ValueError):
            list(fs.iter_file_chunks(3, missing="skip"))
        with self.assertRaises(ValueError):
            list(fs.iter_file_chunks(3, start=-1))
        with self.assertRaises(ValueError):
            list(fs.iter_file_chunks(3, max_hole_chunk=0))

    def test_chunks_full_partial_and_missing_modes(self):
        fs = self.fs4
        x = self.i4["ext3"]
        size, expected = x["size"], x["expected"]
        chunks = list(fs.iter_file_chunks(3, max_hole_chunk=BS4))
        self.assertEqual([c.kind for c in chunks],
                         ["data", "data", "hole", "unwritten", "unwritten", "zero", "data"])
        self.assertEqual([(c.offset, c.length) for c in chunks],
                         [(0, BS4), (BS4, BS4), (2 * BS4, BS4), (3 * BS4, BS4), (4 * BS4, BS4),
                          (5 * BS4, BS4), (6 * BS4, 123)])
        self.assertEqual(b"".join(c.data for c in chunks), expected)
        self.assertEqual(chunks[5].data, fill(0, BS4))
        # Default max_hole_chunk merges adjacent unwritten blocks into one zero chunk.
        kinds = [(c.kind, c.length) for c in fs.iter_file_chunks(3)]
        self.assertEqual(kinds, [("data", BS4), ("data", BS4), ("hole", BS4),
                                 ("unwritten", 2 * BS4), ("zero", BS4), ("data", 123)])
        part = list(fs.iter_file_chunks(3, start=BS4 - 2, end=3 * BS4 + 5))
        self.assertEqual((part[0].offset, part[0].length, part[0].data), (BS4 - 2, 2, b"AA"))
        self.assertEqual((part[-1].offset, part[-1].length, part[-1].data), (3 * BS4, 5, fill(0, 5)))
        self.assertEqual(b"".join(c.data for c in part), expected[BS4 - 2:3 * BS4 + 5])
        self.assertEqual(list(fs.iter_file_chunks(3, start=size + 5)), [])
        # A present all-zero stored block is reported as kind='zero'; it is not a hole.
        # When that same physical block is unavailable, only explicit missing modes yield data.
        cb_raise = fs.callback
        fs.callback = self.ext4.callback(missing={x["c0"]})
        try:
            fs._cache.clear()
            with self.assertRaises(e4.MissingBlockError) as cm:
                fs.read_file_range(3)
            self.assertEqual((cm.exception.block, cm.exception.purpose), (x["c0"],
                             "logical block 5 (bytes 20480..24575) of inode 3"))
            self.assertEqual(fs.read_file_range(3, missing="zero"), expected)
            self.assertEqual(fs.read_file_range(3, missing="zero", offset=5 * BS4, length=BS4), fill(0, BS4))
            ch = list(fs.iter_file_chunks(3, missing="include", max_hole_chunk=BS4))
            self.assertEqual([(c.kind, c.offset, c.length, len(c.data)) for c in ch if c.kind == "missing"],
                             [("missing", 5 * BS4, BS4, 0)])
            self.assertEqual(b"".join(c.data for c in ch), expected[:5 * BS4] + expected[6 * BS4:])
            ch = list(fs.iter_file_chunks(3, missing="zero", max_hole_chunk=BS4))
            self.assertEqual([(c.kind, c.offset, c.length, c.data) for c in ch if c.kind == "missing"],
                             [("missing", 5 * BS4, BS4, fill(0, BS4))])
        finally:
            fs.callback = cb_raise
            fs._cache.clear()
        # Unwritten physical blocks are never read, so missing them does not matter.
        old = fs.callback
        fs.callback = self.ext4.callback(missing={x["b0"], x["b1"]})
        self.ext4.calls.clear()
        try:
            self.assertEqual(fs.read_file_range(3), expected)
            self.assertNotIn(x["b0"], self.ext4.calls)
            self.assertNotIn(x["b1"], self.ext4.calls)
        finally:
            fs.callback = old
            fs._cache.clear()

    def test_export_streams_and_missing_policy(self):
        fs = self.fs4
        x = self.i4["ext3"]
        size, expected = x["size"], x["expected"]
        sink = Sink()
        report = fs.export_file(3, sink)
        self.assertEqual(bytes(sink.buf), expected)
        self.assertEqual((report.file_size, report.requested_start, report.requested_end,
                          report.bytes_written, report.chunks_written, report.missing_ranges),
                         (size, 0, size, size, 6, ()))
        partial = Sink(limit=7)
        report = fs.export_file("/extents.bin", partial)
        self.assertEqual(bytes(partial.buf), expected)
        self.assertGreater(partial.calls, 6)
        self.assertEqual((report.bytes_written, report.missing_ranges), (size, ()))
        none_sink = NoneSink()
        report = fs.export_file(3, none_sink.write)
        self.assertEqual(bytes(none_sink.buf), expected)
        ranged = Sink(limit=11)
        report = fs.export_file(3, ranged, start=BS4 + 3, end=4 * BS4 + 9)
        self.assertEqual(bytes(ranged.buf), expected[BS4 + 3:4 * BS4 + 9])
        self.assertEqual((report.requested_start, report.requested_end, report.bytes_written),
                         (BS4 + 3, 4 * BS4 + 9, 3 * BS4 + 6))
        empty = Sink()
        report = fs.export_file(3, empty, start=size + 100)
        self.assertEqual((report.bytes_written, report.chunks_written, bytes(empty.buf)), (0, 0, b""))
        with self.assertRaises(TypeError):
            fs.export_file(3, object())
        with self.assertRaises(ValueError):
            fs.export_file(3, Sink(), on_missing="bad")
        with self.assertRaises(ValueError):
            fs.export_file(3, Sink(), start=-1)
        for bad in (0, -1, True, "x"):
            with self.assertRaises((IOError, TypeError), msg=repr(bad)):
                class BadSink:
                    def write(self, data, bad=bad):
                        return bad
                fs.export_file(17, BadSink())
        # Missing stored data block with zero / skip / raise policies.
        old = fs.callback
        fs.callback = self.ext4.callback(missing={x["c0"]})
        fs._cache.clear()
        try:
            zs = Sink()
            rep = fs.export_file(3, zs, on_missing="zero")
            self.assertEqual(bytes(zs.buf), expected)
            self.assertEqual((rep.bytes_written, rep.chunks_written, rep.missing_ranges),
                             (size, 6, ((5 * BS4, BS4),)))
            ss = Sink()
            rep = fs.export_file(3, ss, on_missing="skip")
            self.assertEqual(bytes(ss.buf), expected[:5 * BS4] + expected[6 * BS4:])
            self.assertEqual((rep.bytes_written, rep.chunks_written, rep.missing_ranges),
                             (size - BS4, 5, ((5 * BS4, BS4),)))
            rs = Sink()
            with self.assertRaises(e4.MissingBlockError):
                fs.export_file(3, rs, on_missing="raise")
            self.assertEqual(len(rs.buf), 5 * BS4)   # earlier chunks were already streamed
            ios = Sink()
            rep = fs.export_file(4, ios, on_missing="zero")   # treed.bin has no missing mapped data
            self.assertEqual(rep.missing_ranges, ())
        finally:
            fs.callback = old
            fs._cache.clear()

    def test_file_reader_seek_readinto_and_errors(self):
        fs = self.fs4
        expected = self.i4["ext3"]["expected"]
        f = fs.open_file(3)
        self.assertTrue(f.readable() and f.seekable() and not f.writable())
        self.assertEqual((f.name, f.size, f.tell()), ("ext4:inode-3", len(expected), 0))
        self.assertEqual(f.read(5), b"AAAAA")
        self.assertEqual(f.tell(), 5)
        self.assertEqual(f.read(0), b"")
        self.assertEqual(f.seek(BS4 - 2), BS4 - 2)
        self.assertEqual(f.read(6), b"AABBBB")
        self.assertEqual(f.seek(1, io.SEEK_CUR), BS4 + 5)
        self.assertEqual(f.read(2), b"BB")
        self.assertEqual(f.seek(-123, io.SEEK_END), len(expected) - 123)
        self.assertEqual(f.readall(), b"D" * 123)
        self.assertEqual(f.read(10), b"")
        self.assertEqual(f.seek(len(expected) + 50), len(expected) + 50)
        self.assertEqual(f.read(), b"")
        self.assertEqual(f.read(None), b"")
        f.seek(0)
        buf = bytearray(10)
        self.assertEqual(f.readinto(buf), 10)
        self.assertEqual(bytes(buf), b"A" * 10)
        self.assertEqual(f.tell(), 10)
        f.seek(3 * BS4)    # inside unwritten extent -> zeros, not stale bytes
        self.assertEqual(f.read(4), b"\x00" * 4)
        with self.assertRaises(ValueError):
            f.seek(-1)
        with self.assertRaises(ValueError):
            f.seek(0, 99)
        f.close()
        with self.assertRaises(ValueError):
            f.read(1)
        self.assertEqual(fs.open_file("/fastlink").read(), expected)
        self.assertEqual(fs.open_file(13).read(), b"extents.bin")
        with self.assertRaises(e4.Ext4Error):
            fs.open_file(2)
        with self.assertRaises(e4.Ext4Error):
            fs.open_file("/indexed")
        # Missing data raises through FileReader and does not silently advance.
        old = fs.callback
        fs.callback = self.ext4.callback(missing={self.i4["ext3"]["a0"]})
        fs._cache.clear()
        try:
            g = fs.open_file(3)
            with self.assertRaises(e4.MissingBlockError):
                g.read(4)
            self.assertEqual(g.tell(), 0)
        finally:
            fs.callback = old
            fs._cache.clear()


class Sink:
    def __init__(self, limit=None):
        self.buf = bytearray()
        self.limit = limit
        self.calls = 0

    def write(self, data):
        self.calls += 1
        n = len(data) if self.limit is None else min(len(data), self.limit)
        self.buf.extend(bytes(data[:n]))
        return n


class NoneSink:
    def __init__(self):
        self.buf = bytearray()

    def write(self, data):
        self.buf.extend(bytes(data))
        # Returning None means "all accepted" for a non-blocking Writer.


class TestExt4DirectoriesToleranceAndErrors(Base):
    def test_htree_scan_and_skip_interior_nodes(self):
        fs = self.fs4
        listing = fs.read_dir("/indexed")
        self.assertEqual(listing.issues, [])
        self.assertEqual([e.name for e in listing.entries],
                         [".", "..", "alpha.txt", "beta.txt", "gamma.txt", "omega.txt"])
        self.assertEqual([e.block for e in listing.entries[2:]],
                         [self.i4["htree"][2]] * 2 + [self.i4["htree"][3]] * 2)
        for name, ino in (("alpha.txt", 10), ("beta.txt", 11), ("gamma.txt", 12), ("omega.txt", 17)):
            self.assertEqual(fs.resolve("/indexed/" + name), ino)
        self.assertEqual(fs.stat("/indexed").ino, 6)
        self.assertTrue(fs.get_inode(6).is_indexed_dir)
        # If INDEX_FL were cleared, the dx interior block would be scanned linearly.
        im2 = self.ext4.clone()
        off = 4 * BS4 + (6 - 1) * 256 + 0x20
        flags = struct.unpack_from("<I", im2.data, off)[0]
        struct.pack_into("<I", im2.data, off, flags & ~0x1000)
        fs2 = e4.Ext4FS(im2.callback())
        listing2 = fs2.read_dir(6)
        self.assertEqual([e.name for e in listing2.entries],
                         [".", "..", "alpha.txt", "beta.txt", "gamma.txt", "omega.txt"])
        self.assertEqual([e.inode for e in listing2.entries if e.inode != 6], [2, 10, 11, 12, 17])

    def test_missing_htree_node_hit_wins_over_damage(self):
        fs = self.fs4
        h0, h1, h2, h3 = self.i4["htree"]
        fs.callback = self.ext4.callback(missing={h1})
        fs._cache.clear()
        listing = fs.read_dir(6)
        self.assertEqual([e.name for e in listing.entries],
                         [".", "..", "alpha.txt", "beta.txt", "gamma.txt", "omega.txt"])
        self.assertEqual([(i.kind, i.block) for i in listing.issues], [("missing_block", h1)])
        # Existing names in other blocks are still found even though interior index block is lost.
        for name, ino in (("alpha.txt", 10), ("gamma.txt", 12), ("omega.txt", 17)):
            self.assertEqual(fs.resolve("/indexed/" + name), ino)
        with self.assertRaises(e4.MissingBlockError) as cm:
            fs.resolve("/indexed/does-not-exist")
        self.assertEqual(cm.exception.block, h1)
        with self.assertRaises(e4.MissingBlockError):
            fs.read_dir(6, strict=True)
        errs = []
        walked = list(fs.walk("/indexed", errors=errs))
        self.assertEqual([w.name for w in walked], ["alpha.txt", "beta.txt", "gamma.txt", "omega.txt"])
        self.assertEqual([(i.kind, i.block, i.path) for i in errs], [("missing_block", h1, "/indexed")])
        with self.assertRaises(e4.MissingBlockError):
            list(fs.walk("/indexed", on_error="raise"))
        # Losing a leaf containing the requested name is reported, not treated as "not found".
        fs.callback = self.ext4.callback(missing={h3})
        fs._cache.clear()
        self.assertEqual(fs.resolve("/indexed/alpha.txt"), 10)
        with self.assertRaises(e4.MissingBlockError) as cm:
            fs.resolve("/indexed/gamma.txt")
        self.assertEqual(cm.exception.block, h3)

    def test_zero_and_corrupt_directory_block_are_tolerated(self):
        fs = self.fs4
        h0, h1, h2, h3 = self.i4["htree"]
        old = fs.callback
        fs.callback = self.ext4.callback()
        fs._cache.clear()
        # Present all-zero directory block -> zero_block issue, not missing.
        def zero_leaf(n):
            if n == h2:
                return fill(0, BS4)
            return old(n)
        fs.callback = zero_leaf
        listing = fs.read_dir(6)
        self.assertEqual([(i.kind, i.block) for i in listing.issues], [("zero_block", h2)])
        self.assertEqual([e.name for e in listing.entries],
                         [".", "..", "gamma.txt", "omega.txt"])
        self.assertEqual(fs.resolve("/indexed/gamma.txt"), 12)
        with self.assertRaises(e4.ZeroBlockError) as cm:
            fs.resolve("/indexed/alpha.txt")
        self.assertEqual(cm.exception.block, h2)
        fs.callback = old
        fs._cache.clear()
        # Corrupt rec_len in leaf A: gamma in leaf B is still reachable; alpha is undecidable.
        im = self.ext4.clone()
        off = h2 * BS4
        struct.pack_into("<H", im.data, off + 4, 0)
        fs2 = e4.Ext4FS(im.callback())
        listing = fs2.read_dir(6)
        self.assertEqual([i.kind for i in listing.issues], ["corrupt_directory_record"])
        self.assertEqual((listing.issues[0].block, listing.issues[0].offset), (h2, 0))
        self.assertEqual([e.name for e in listing.entries], [".", "..", "gamma.txt", "omega.txt"])
        self.assertEqual(fs2.resolve("/indexed/gamma.txt"), 12)
        with self.assertRaises(e4.CorruptMetadataError):
            fs2.resolve("/indexed/alpha.txt")
        with self.assertRaises(e4.CorruptMetadataError):
            fs2.read_dir(6, strict=True)

    def test_missing_root_block_tolerant_lookup(self):
        fs = self.fs4
        r0, r1 = self.i4["root"]
        fs.callback = self.ext4.callback(missing={r0})
        fs._cache.clear()
        root = fs.read_dir(2)
        self.assertEqual([(i.kind, i.block) for i in root.issues], [("missing_block", r0)])
        self.assertEqual([e.name for e in root.entries], ["deep2.txt", "zlast"])
        self.assertEqual(fs.resolve("/zlast"), 14)        # found in surviving second block
        with self.assertRaises(e4.MissingBlockError) as cm:
            fs.resolve("/extents.bin")
        self.assertEqual(cm.exception.block, r0)
        errs = []
        got = list(fs.walk(2, errors=errs))
        self.assertEqual([w.path for w in got], ["/deep2.txt", "/zlast"])
        self.assertEqual([(i.kind, i.block) for i in errs], [("missing_block", r0)])
        with self.assertRaises(e4.MissingBlockError):
            list(fs.walk(2, on_error="raise"))

    def test_block_error_classification(self):
        table = 4
        def zero(n):
            return fill(0, BS4) if n == table else self.ext4.block(n)
        with self.assertRaises(e4.ZeroBlockError) as cm:
            e4.Ext4FS(zero).get_inode(2)
        self.assertEqual(cm.exception.block, table)
        def short(n):
            return fill(0x11, 100) if n == table else self.ext4.block(n)
        with self.assertRaises(e4.ShortBlockError) as cm:
            e4.Ext4FS(short).get_inode(2)
        self.assertEqual((cm.exception.block, cm.exception.expected, cm.exception.got), (table, BS4, 100))
        def raises(n):
            if n == table:
                raise RuntimeError("provider exploded")
            return self.ext4.block(n)
        with self.assertRaises(e4.CallbackError):
            e4.Ext4FS(raises).get_inode(2)
        def wrong(n):
            return "not bytes" if n == table else self.ext4.block(n)
        with self.assertRaises(e4.CallbackError):
            e4.Ext4FS(wrong).get_inode(2)
        fs = e4.Ext4FS(self.ext4.callback())
        with self.assertRaises(e4.BlockOutOfRangeError):
            fs._read_meta(128, "test")
        with self.assertRaises(ValueError):
            fs.raw_block(-1)
        with self.assertRaises(ValueError):
            fs.raw_block(False)
        with self.assertRaises(e4.InodeError):
            fs.get_group_desc(1)
        self.assertEqual(fs.get_group_desc(0).inode_table, 4)
        # Lower-level read APIs expose None for missing raw blocks without inventing bytes.
        fs.callback = self.ext4.callback(missing={4})
        self.assertIsNone(fs.raw_block(4))


class TestExtentCorruption(Base):
    def mutate(self, ino, offset, data):
        im = self.ext4.clone()
        base = 4 * BS4 + (ino - 1) * 256 + offset
        im.data[base:base + len(data)] = data
        return e4.Ext4FS(im.callback())

    def test_bad_magic_and_header_counts(self):
        fs = self.mutate(3, 0x28, b"\x34\x12")
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        fs = self.mutate(3, 0x28 + 2, struct.pack("<H", 5))     # entries > eh_max=4
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        fs = self.mutate(3, 0x28 + 6, b"\x09")                 # depth 9 > safety limit
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        fs = self.mutate(3, 0x28 + 4, struct.pack("<H", 5))     # eh_max > root capacity
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        fs = self.mutate(3, 0x28 + 12 + 4, struct.pack("<H", 0))  # ee_len == 0
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        fs = self.mutate(3, 0x28 + 12 + 8, struct.pack("<H", 0xFFFF))
        fs = self.mutate(3, 0x28 + 12 + 10, struct.pack("<I", 0xFFFFFFF0))
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)

    def test_overlap_order_physical_range_and_leaf_metadata(self):
        # First leaf extent starts at logical 3 -> overlaps second extent at 3.
        fs = self.mutate(3, 0x28 + 12, struct.pack("<I", 3))
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        # Second extent logical 100 then third at5 -> out of order.
        fs = self.mutate(3, 0x28 + 24, struct.pack("<I", 100))
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(3)
        # Valid physically contiguous extent pointing past blocks_count (128).
        im = self.ext4.clone()
        root = extent_root([extent_leaf(0, 2, 127, True)], 0)
        base = 4 * BS4 + 2 * 256 + 0x28
        im.data[base:base + 60] = root
        with self.assertRaises(e4.CorruptExtentError):
            e4.Ext4FS(im.callback()).extent_runs(3)
        # Leaf node with too many entries for its header.
        t = self.i4["ext4"]
        im = self.ext4.clone()
        off = t["leaf1"] * BS4
        struct.pack_into("<HH", im.data, off + 2, 2, 1)
        with self.assertRaises(e4.CorruptExtentError):
            e4.Ext4FS(im.callback()).extent_runs(4)
        # Index pointing out of range.
        fs = self.mutate(4, 0x28 + 12 + 4, struct.pack("<I", 127))
        fs = self.mutate(4, 0x28 + 12 + 8, struct.pack("<H", 1))
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(4)
        # Child depth must equal parent depth - 1.
        im = self.ext4.clone()
        off = t["leaf1"] * BS4 + 6
        im.data[off:off + 2] = struct.pack("<H", 1)
        with self.assertRaises(e4.CorruptExtentError):
            e4.Ext4FS(im.callback()).extent_runs(4)
        # Index ei_block must equal child's first extent ee_block.
        fs = self.mutate(4, 0x28 + 12, struct.pack("<I", 1))
        with self.assertRaises(e4.CorruptExtentError):
            fs.extent_runs(4)

    def test_extent_cycle_and_shared_subtree(self):
        t = self.i4["ext4"]
        leaf1 = t["leaf1"]
        im = self.ext4.clone()
        # Root becomes depth 2 and points to block 17, now a depth-1 node indexing itself.
        root_off = 4 * BS4 + 3 * 256 + 0x28
        im.data[root_off:root_off + 60] = extent_root([extent_index(0, leaf1)], 2)
        off = leaf1 * BS4
        node = extent_node(BS4, [extent_index(0, leaf1)], 1)
        im.data[off:off + BS4] = node
        fs = e4.Ext4FS(im.callback())
        with self.assertRaises(e4.ExtentCycleError):
            fs.extent_runs(4)
        # Two root indexes referencing the same internal block -> shared subtree rejected.
        im = self.ext4.clone()
        node = extent_node(BS4, [extent_index(0, leaf1)], 1)
        internal = im.clone()
        # Build a depth-2 root with two indexes to one and the same depth-1 node.
        root2 = extent_root([extent_index(0, leaf1), extent_index(4, leaf1)], 2)
        base = 4 * BS4 + 3 * 256 + 0x28
        im.data[base:base + 60] = root2
        im.data[leaf1 * BS4:(leaf1 + 1) * BS4] = node
        with self.assertRaises(e4.ExtentCycleError):
            e4.Ext4FS(im.callback()).extent_runs(4)
        self.assertIsInstance(internal, Image)


if __name__ == "__main__":
    unittest.main(verbosity=2)
