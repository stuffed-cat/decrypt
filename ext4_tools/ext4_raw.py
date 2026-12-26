"""ext4_raw.py -- tolerant, read-only, pure-stdlib ext2/ext3/ext4 parser.

The parser never opens a device and never writes anything.  All reads go
through a caller supplied callback::

    raw_block = read_block(block_number)   # bytes, or None if unavailable

`block_number` is an ext4 filesystem block number (not a byte offset and not a
host-sector number).  A successful callback returns the complete filesystem
block (``s_blocksize`` bytes).  Returning ``None`` means the block was *not
recovered*; bytes of the right length are a present block even if all zero.
The toolkit deliberately keeps those two cases apart:

* ``MissingBlockError`` -- the callback returned None;
* ``ZeroBlockError``   -- a present metadata block is all zero, where non-zero
                         structural data was required;
* ``ShortBlockError``  -- a callback returned the wrong number of bytes;
* regular data blocks may legitimately be all zero (stored zero block).

Example::

    from ext4_raw import Ext4FS, MissingBlockError
    fs = Ext4FS(lambda blk: my_sparse_image.get(blk))  # block -> bytes|None
    print(fs.superblock.volume_name, fs.block_size)
    ino = fs.resolve("/var/lib/postgresql/17/main/base/16384/2619")
    data = fs.read_file_range(ino, 0, 8192)

See README.md for the callback contract, API and limitations.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field, replace
import io
import os
import struct
from typing import Any, Callable, Iterator, Optional

__version__ = "1.0.0"
__all__ = [
    "Ext4FS", "open_ext4", "read_ext4", "parse_superblock", "crc32c",
    "Superblock", "GroupDescriptor", "Inode", "Extent", "ExtentRun",
    "MappedRun", "DirEntry", "DirListing", "WalkEntry", "Issue", "FileChunk",
    "ExportReport", "FileReader", "JournalInfo",
    "Ext4Error", "BadSuperblockError", "UnsupportedFilesystemError",
    "CallbackError", "BlockReadError", "MissingBlockError", "ShortBlockError",
    "ZeroBlockError", "CorruptMetadataError", "BlockOutOfRangeError",
    "ExtentError", "CorruptExtentError", "ExtentCycleError", "InlineDataError",
    "InodeError", "InodeNotAllocatedError", "Ext4NotADirectoryError",
    "PathNotFoundError", "SymlinkLoopError", "SymlinkError",
    "NotASymlinkError",
]

# ---------------------------------------------------------------------------
# On-disk constants (Linux fs/ext4/ext4.h, ext4_extents.h, ext2_fs.h)
# ---------------------------------------------------------------------------
EXT4_SUPER_MAGIC = 0xEF53
EXT4_EXT_MAGIC = 0xF30A
EXT2_EXTENT_MAX_LEN = 0x8000         # max initialized extent length
EXT4_XATTR_MAGIC = 0xEA020000
EXT4_XATTR_INDEX_SYSTEM = 7

# Feature flags
COMPAT_DIR_PREALLOC = 0x1
COMPAT_IMAGIC_INODES = 0x2
COMPAT_HAS_JOURNAL = 0x4
COMPAT_EXT_ATTR = 0x8
COMPAT_RESIZE_INODE = 0x10
COMPAT_DIR_INDEX = 0x20
COMPAT_LAZY_BG = 0x40
COMPAT_EXCLUDE_INODE = 0x80
COMPAT_EXCLUDE_BITMAP = 0x100
COMPAT_SPARSE_SUPER2 = 0x200
COMPAT_FAST_COMMIT = 0x400
COMPAT_STABLE_INODES = 0x800
COMPAT_ORPHAN_FILE = 0x1000

INCOMPAT_COMPRESSION = 0x1
INCOMPAT_FILETYPE = 0x2
INCOMPAT_RECOVER = 0x4
INCOMPAT_JOURNAL_DEV = 0x8
INCOMPAT_META_BG = 0x10
INCOMPAT_EXTENTS = 0x40
INCOMPAT_64BIT = 0x80
INCOMPAT_MMP = 0x100
INCOMPAT_FLEX_BG = 0x200
INCOMPAT_EA_INODE = 0x400
INCOMPAT_DIRDATA = 0x1000
INCOMPAT_CSUM_SEED = 0x2000
INCOMPAT_LARGEDIR = 0x4000
INCOMPAT_INLINE_DATA = 0x8000
INCOMPAT_ENCRYPT = 0x10000
INCOMPAT_CASEFOLD = 0x20000

RO_COMPAT_SPARSE_SUPER = 0x1
RO_COMPAT_LARGE_FILE = 0x2
RO_COMPAT_BTREE_DIR = 0x4
RO_COMPAT_HUGE_FILE = 0x8
RO_COMPAT_GDT_CSUM = 0x10
RO_COMPAT_DIR_NLINK = 0x20
RO_COMPAT_EXTRA_ISIZE = 0x40
RO_COMPAT_HAS_SNAPSHOT = 0x80
RO_COMPAT_QUOTA = 0x100
RO_COMPAT_BIGALLOC = 0x200
RO_COMPAT_METADATA_CSUM = 0x400
RO_COMPAT_REPLICA = 0x800
RO_COMPAT_READONLY = 0x1000
RO_COMPAT_PROJECT = 0x2000
RO_COMPAT_SHARED_BLOCKS = 0x4000
RO_COMPAT_VERITY = 0x8000
RO_COMPAT_ORPHAN_PRESENT = 0x10000

_COMPAT_NAMES = [
    (COMPAT_DIR_PREALLOC, "dir_prealloc"), (COMPAT_IMAGIC_INODES, "imagic_inodes"),
    (COMPAT_HAS_JOURNAL, "has_journal"), (COMPAT_EXT_ATTR, "ext_attr"),
    (COMPAT_RESIZE_INODE, "resize_inode"), (COMPAT_DIR_INDEX, "dir_index"),
    (COMPAT_LAZY_BG, "lazy_bg"), (COMPAT_EXCLUDE_INODE, "exclude_inode"),
    (COMPAT_EXCLUDE_BITMAP, "exclude_bitmap"), (COMPAT_SPARSE_SUPER2, "sparse_super2"),
    (COMPAT_FAST_COMMIT, "fast_commit"), (COMPAT_STABLE_INODES, "stable_inodes"),
    (COMPAT_ORPHAN_FILE, "orphan_file"),
]
_INCOMPAT_NAMES = [
    (INCOMPAT_COMPRESSION, "compression"), (INCOMPAT_FILETYPE, "filetype"),
    (INCOMPAT_RECOVER, "recover"), (INCOMPAT_JOURNAL_DEV, "journal_dev"),
    (INCOMPAT_META_BG, "meta_bg"), (0x20, "extents_old_unknown_0x20"),
    (INCOMPAT_EXTENTS, "extents"), (INCOMPAT_64BIT, "64bit"),
    (INCOMPAT_MMP, "mmp"), (INCOMPAT_FLEX_BG, "flex_bg"),
    (INCOMPAT_EA_INODE, "ea_inode"), (INCOMPAT_DIRDATA, "dirdata"),
    (INCOMPAT_CSUM_SEED, "metadata_csum_seed"), (INCOMPAT_LARGEDIR, "large_dir"),
    (INCOMPAT_INLINE_DATA, "inline_data"), (INCOMPAT_ENCRYPT, "encrypt"),
    (INCOMPAT_CASEFOLD, "casefold"),
]
_RO_COMPAT_NAMES = [
    (RO_COMPAT_SPARSE_SUPER, "sparse_super"), (RO_COMPAT_LARGE_FILE, "large_file"),
    (RO_COMPAT_BTREE_DIR, "btree_dir"), (RO_COMPAT_HUGE_FILE, "huge_file"),
    (RO_COMPAT_GDT_CSUM, "uninit_bg/gdt_csum"), (RO_COMPAT_DIR_NLINK, "dir_nlink"),
    (RO_COMPAT_EXTRA_ISIZE, "extra_isize"), (RO_COMPAT_HAS_SNAPSHOT, "snapshot"),
    (RO_COMPAT_QUOTA, "quota"), (RO_COMPAT_BIGALLOC, "bigalloc"),
    (RO_COMPAT_METADATA_CSUM, "metadata_csum"), (RO_COMPAT_REPLICA, "replica"),
    (RO_COMPAT_READONLY, "readonly"), (RO_COMPAT_PROJECT, "project"),
    (RO_COMPAT_SHARED_BLOCKS, "shared_blocks"), (RO_COMPAT_VERITY, "verity"),
    (RO_COMPAT_ORPHAN_PRESENT, "orphan_present"),
]
_KNOWN_INCOMPAT = 0
for _bit, _name in _INCOMPAT_NAMES:
    _KNOWN_INCOMPAT |= _bit
_ALLOWED_INCOMPAT = _KNOWN_INCOMPAT & ~(INCOMPAT_COMPRESSION | INCOMPAT_JOURNAL_DEV)

# Inode flags (i_flags)
EXT4_SECRM_FL = 0x1
EXT4_INDEX_FL = 0x1000
EXT4_ENCRYPT_FL = 0x800
EXT4_EXTENTS_FL = 0x80000
EXT4_EA_INODE_FL = 0x200000
EXT4_VERITY_FL = 0x100000
EXT4_INLINE_DATA_FL = 0x10000000

EXT4_ROOT_INO = 2
EXT4_GOOD_OLD_INODE_SIZE = 128
JBD2_MAGIC = 0xC03B3998
JBD2_SUPERBLOCK_V1 = 3
JBD2_SUPERBLOCK_V2 = 4

_MODE_TYPES = {
    0x8000: "file", 0x4000: "dir", 0xA000: "symlink", 0x1000: "fifo",
    0x2000: "char", 0x6000: "block", 0xC000: "socket",
}
_DIRENT_TYPES = {
    0: "unknown", 1: "file", 2: "dir", 3: "char", 4: "block", 5: "fifo",
    6: "socket", 7: "symlink",
}
MAX_EXTENT_DEPTH = 8                # ext4's real maximum is 5
_DEFAULT_HOLE_CHUNK = 1024 * 1024


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class Ext4Error(Exception):
    """Base class for all parser errors."""


class BadSuperblockError(Ext4Error):
    """No plausible primary ext2/3/4 superblock could be parsed."""


class UnsupportedFilesystemError(Ext4Error):
    """A filesystem feature would make raw reads silently incorrect."""


class CallbackError(Ext4Error):
    """The block callback raised or returned something other than bytes/None."""


class BlockReadError(Ext4Error):
    """Base class for block level read failures."""

    def __init__(self, block: int, purpose: Optional[str] = None,
                 detail: Optional[str] = None):
        self.block = block
        self.purpose = purpose
        self.detail = detail
        msg = "block %d is unavailable" % block
        if purpose:
            msg = "block %d (%s) is unavailable" % (block, purpose)
        if detail:
            msg += ": " + detail
        super().__init__(msg)


class MissingBlockError(BlockReadError):
    """The callback returned None for a needed filesystem block."""

    def __init__(self, block: int, purpose: Optional[str] = None,
                 detail: Optional[str] = "callback returned None"):
        super().__init__(block, purpose, detail)


class ShortBlockError(BlockReadError):
    """The callback returned bytes, but not the expected block length."""

    def __init__(self, block: int, expected: int, got: int,
                 purpose: Optional[str] = None):
        self.expected = expected
        self.got = got
        super().__init__(block, purpose, "expected %d bytes, got %d" % (expected, got))


class ZeroBlockError(BlockReadError):
    """A present metadata block is entirely zero where structure was required."""

    def __init__(self, block: int, purpose: Optional[str] = None,
                 detail: Optional[str] = "present block is entirely zero"):
        super().__init__(block, purpose, detail)


class CorruptMetadataError(Ext4Error):
    """On-disk metadata does not satisfy the ext4 format."""


class BlockOutOfRangeError(CorruptMetadataError):
    def __init__(self, block: int, limit: int, purpose: Optional[str] = None):
        self.block = block
        self.limit = limit
        self.purpose = purpose
        Extra = " (%s)" % purpose if purpose else ""
        super().__init__("block number %d%s is outside filesystem range [0, %d)"
                         % (block, Extra, limit))


class ExtentError(CorruptMetadataError):
    """Generic extent tree / block mapping error."""


class CorruptExtentError(ExtentError):
    """Malformed extent header, entry or index."""


class ExtentCycleError(ExtentError):
    """An extent index points to a block already visited (loop/shared subtree)."""


class InlineDataError(CorruptMetadataError):
    """Inline data (i_block + system.data xattr) is malformed."""


class InodeError(Ext4Error):
    """Invalid inode number or unreadable inode."""


class InodeNotAllocatedError(InodeError):
    """The inode slot is present but i_mode says it is free (all-zero or mode 0)."""


class Ext4NotADirectoryError(Ext4Error):
    """A path component or directory scan target is not a directory."""


class PathNotFoundError(Ext4Error):
    """A path component does not exist in the live directory entries."""


class SymlinkError(Ext4Error):
    """Symlink could not be read/followed."""


class SymlinkLoopError(SymlinkError):
    """Too many symlink expansions (or a symlink cycle)."""


class NotASymlinkError(SymlinkError):
    """readlink was requested for an inode that is not a symlink."""


# ---------------------------------------------------------------------------
# Superblock
# ---------------------------------------------------------------------------
def _u8(b: bytes, o: int) -> int:
    return b[o]


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def _s32(v: int) -> int:
    return v - 0x100000000 if v & 0x80000000 else v


def _signed(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def _cstring(raw: bytes) -> str:
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("utf-8", "replace")


def _decode_name(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def _encode_name(name: str) -> bytes:
    return name.encode("utf-8", "surrogateescape")


_CRC32C_TABLE: Optional[list[int]] = None


def crc32c(crc: int, data: bytes) -> int:
    """Castagnoli CRC32C as used by ext4 (no final xor, initial crc supplied)."""
    global _CRC32C_TABLE
    if _CRC32C_TABLE is None:
        table = []
        poly = 0x82F63B78
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ (poly if c & 1 else 0)
            table.append(c)
        _CRC32C_TABLE = table
    table = _CRC32C_TABLE
    for b in data:
        crc = (crc >> 8) ^ table[(crc ^ b) & 0xFF]
    return crc & 0xFFFFFFFF


def _feature_names(value: int, table: list[tuple[int, str]]) -> list[str]:
    return [name for bit, name in table if value & bit]


@dataclass(frozen=True)
class Superblock:
    """Decoded primary ext2/3/4 superblock (all sizes in filesystem units)."""
    raw: bytes = field(repr=False, compare=False)
    inodes_count: int
    blocks_count: int
    free_blocks_count: int
    free_inodes_count: int
    first_data_block: int
    block_size: int
    blocks_per_group: int
    clusters_per_group: int
    inodes_per_group: int
    magic: int
    state: int
    errors: int
    rev_level: int
    creator_os: int
    first_ino: int
    inode_size: int
    block_group_nr: int
    feature_compat: int
    feature_incompat: int
    feature_ro_compat: int
    uuid: str
    volume_name: str
    last_mounted: str
    desc_size: int
    default_mount_opts: int
    first_meta_bg: int
    journal_inum: int
    journal_dev: int
    last_orphan: int
    hash_seed: tuple[int, int, int, int]
    def_hash_version: int
    min_extra_isize: int
    want_extra_isize: int
    flags: int
    mmp_block: int
    log_groups_per_flex: int
    checksum_type: int
    checksum_seed: int
    num_groups: int
    gdt_start_block: int
    has_64bit: bool
    has_extents: bool
    has_filetype: bool
    has_dir_index: bool
    has_inline_data: bool
    has_journal: bool
    needs_recovery: bool
    has_metadata_csum: bool
    has_bigalloc: bool
    has_large_dir: bool
    unsupported_incompat: tuple[str, ...]
    unknown_incompat_bits: int
    unknown_ro_compat_bits: int
    unknown_compat_bits: int
    superblock_checksum_valid: Optional[bool]
    feature_names: tuple[str, ...] = field(default_factory=tuple, repr=False)

    @property
    def compat_names(self) -> list[str]:
        return _feature_names(self.feature_compat, _COMPAT_NAMES)

    @property
    def ro_compat_names(self) -> list[str]:
        return _feature_names(self.feature_ro_compat, _RO_COMPAT_NAMES)

    def __str__(self) -> str:
        return ("ext4 magic=0x%x block_size=%d blocks=%d inodes=%d inode_size=%d "
                "desc_size=%d groups=%d uuid=%s label=%r"
                % (self.magic, self.block_size, self.blocks_count, self.inodes_count,
                   self.inode_size, self.desc_size, self.num_groups, self.uuid,
                   self.volume_name))


def parse_superblock(raw: bytes | bytearray | memoryview) -> Superblock:
    """Parse an ext2/3/4 primary superblock without needing any other block.

    Accepted inputs:
      * bytes beginning at filesystem offset 0 (at least 2048 bytes): the
        superblock lives at byte 1024 (magic at byte offset 0x438).
      * a standalone 1024-byte superblock (magic at offset 0x38).
    Does not validate checksums as a hard error; exposes the superblock CRC32C
    result when metadata_csum is advertised.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError("raw must be bytes-like")
    raw = bytes(raw)
    if len(raw) >= 2048 and raw[0x438:0x43A] == b"\x53\xef":
        sb = raw[1024:2048]
    elif len(raw) >= 1024 and raw[0x38:0x3A] == b"\x53\xef":
        sb = raw[:1024]
    else:
        magic_at_438 = _u16(raw, 0x438) if len(raw) >= 0x43A else None
        raise BadSuperblockError(
            "ext2/3/4 magic 0xEF53 not found at byte offset 0x438 (or standalone "
            "offset 0x38); len=%d magic_at_438=%r" % (len(raw), magic_at_438))

    inodes_count = _u32(sb, 0x0)
    blocks_lo = _u32(sb, 0x4)
    free_blocks_lo = _u32(sb, 0xC)
    free_inodes_count = _u32(sb, 0x10)
    first_data_block = _u32(sb, 0x14)
    log_block_size = _u32(sb, 0x18)
    log_cluster_size = _u32(sb, 0x1C)
    blocks_per_group = _u32(sb, 0x20)
    clusters_per_group = _u32(sb, 0x24)
    inodes_per_group = _u32(sb, 0x28)
    state = _u16(sb, 0x3A)
    errors = _u16(sb, 0x3C)
    rev_level = _u32(sb, 0x4C)
    creator_os = _u32(sb, 0x48)
    if rev_level == 0:
        first_ino = 11
        inode_size = 128
        feature_compat = feature_incompat = feature_ro_compat = 0
    else:
        first_ino = _u32(sb, 0x54)
        inode_size = _u16(sb, 0x58)
        feature_compat = _u32(sb, 0x5C)
        feature_incompat = _u32(sb, 0x60)
        feature_ro_compat = _u32(sb, 0x64)
    if log_block_size > 6:
        raise BadSuperblockError("invalid s_log_block_size=%d" % log_block_size)
    block_size = 1024 << log_block_size
    if blocks_per_group == 0 or inodes_per_group == 0 or inodes_count == 0:
        raise BadSuperblockError("zero blocks_per_group/inodes_per_group/inodes_count")
    has_64bit = bool(feature_incompat & INCOMPAT_64BIT)
    blocks_hi = _u32(sb, 0x150) if has_64bit else 0
    free_blocks_hi = _u32(sb, 0x154) if has_64bit else 0
    blocks_count = blocks_lo | (blocks_hi << 32)
    free_blocks_count = free_blocks_lo | (free_blocks_hi << 32)
    if blocks_count <= first_data_block:
        raise BadSuperblockError("blocks_count=%d <= first_data_block=%d"
                                 % (blocks_count, first_data_block))
    if inode_size < EXT4_GOOD_OLD_INODE_SIZE or inode_size > block_size or \
            (inode_size & (inode_size - 1)) != 0:
        raise BadSuperblockError("invalid s_inode_size=%d for block_size=%d"
                                 % (inode_size, block_size))
    desc_size = _u16(sb, 0xFE) if has_64bit else 32
    if has_64bit and (desc_size < 64 or desc_size > block_size or
                      (desc_size & (desc_size - 1)) != 0):
        raise BadSuperblockError("invalid s_desc_size=%d for 64bit filesystem" % desc_size)
    num_groups = (blocks_count - first_data_block + blocks_per_group - 1) // blocks_per_group
    if num_groups == 0:
        raise BadSuperblockError("filesystem has zero block groups")
    uuid_raw = sb[0x68:0x78]
    uuid = "%s-%s-%s-%s-%s" % (uuid_raw[0:4].hex(), uuid_raw[4:6].hex(),
                               uuid_raw[6:8].hex(), uuid_raw[8:10].hex(),
                               uuid_raw[10:16].hex())
    unknown_incompat_bits = feature_incompat & ~_KNOWN_INCOMPAT
    unsupported = []
    if feature_incompat & INCOMPAT_COMPRESSION:
        unsupported.append("compression")
    if feature_incompat & INCOMPAT_JOURNAL_DEV:
        unsupported.append("journal_dev")
    if feature_ro_compat & RO_COMPAT_SHARED_BLOCKS:
        unsupported.append("shared_blocks")
    if feature_ro_compat & RO_COMPAT_BIGALLOC:
        unsupported.append("bigalloc")
    if feature_incompat & ~_KNOWN_INCOMPAT:
        unsupported.append("unknown_incompat_0x%x" % unknown_incompat_bits)
    has_csum = bool(feature_ro_compat & RO_COMPAT_METADATA_CSUM)
    csum_type = _u8(sb, 0x175)
    sb_csum_valid: Optional[bool] = None
    if has_csum and csum_type == 1:
        stored = _u32(sb, 0x3FC)
        sb_csum_valid = (crc32c(0xFFFFFFFF, sb[:0x3FC]) == stored)
    return Superblock(
        raw=sb, inodes_count=inodes_count, blocks_count=blocks_count,
        free_blocks_count=free_blocks_count, free_inodes_count=free_inodes_count,
        first_data_block=first_data_block, block_size=block_size,
        blocks_per_group=blocks_per_group,
        clusters_per_group=clusters_per_group or blocks_per_group,
        inodes_per_group=inodes_per_group, magic=EXT4_SUPER_MAGIC, state=state,
        errors=errors, rev_level=rev_level, creator_os=creator_os,
        first_ino=first_ino, inode_size=inode_size,
        block_group_nr=_u16(sb, 0x5A), feature_compat=feature_compat,
        feature_incompat=feature_incompat, feature_ro_compat=feature_ro_compat,
        uuid=uuid, volume_name=_cstring(sb[0x78:0x88]),
        last_mounted=_cstring(sb[0x88:0xC8]), desc_size=desc_size,
        default_mount_opts=_u32(sb, 0x100), first_meta_bg=_u32(sb, 0x104),
        journal_inum=_u32(sb, 0xE0), journal_dev=_u32(sb, 0xE4),
        last_orphan=_u32(sb, 0xE8),
        hash_seed=struct.unpack_from("<IIII", sb, 0xEC),
        def_hash_version=_u8(sb, 0xFC), min_extra_isize=_u16(sb, 0x15C),
        want_extra_isize=_u16(sb, 0x15E), flags=_u32(sb, 0x160),
        mmp_block=struct.unpack_from("<Q", sb, 0x168)[0],
        log_groups_per_flex=_u8(sb, 0x174), checksum_type=csum_type,
        checksum_seed=_u32(sb, 0x270), num_groups=num_groups,
        gdt_start_block=first_data_block + 1, has_64bit=has_64bit,
        has_extents=bool(feature_incompat & INCOMPAT_EXTENTS),
        has_filetype=bool(feature_incompat & INCOMPAT_FILETYPE),
        has_dir_index=bool(feature_compat & COMPAT_DIR_INDEX),
        has_inline_data=bool(feature_incompat & INCOMPAT_INLINE_DATA),
        has_journal=bool(feature_compat & COMPAT_HAS_JOURNAL),
        needs_recovery=bool(feature_incompat & INCOMPAT_RECOVER),
        has_metadata_csum=has_csum,
        has_bigalloc=bool(feature_ro_compat & RO_COMPAT_BIGALLOC),
        has_large_dir=bool(feature_incompat & INCOMPAT_LARGEDIR),
        unsupported_incompat=tuple(unsupported),
        unknown_incompat_bits=unknown_incompat_bits,
        unknown_ro_compat_bits=feature_ro_compat & ~sum(b for b, _ in _RO_COMPAT_NAMES),
        unknown_compat_bits=feature_compat & ~sum(b for b, _ in _COMPAT_NAMES),
        superblock_checksum_valid=sb_csum_valid,
        feature_names=tuple(_feature_names(feature_incompat, _INCOMPAT_NAMES)),
    )


# ---------------------------------------------------------------------------
# Small metadata containers
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Issue:
    """A tolerated problem found while scanning directories/trees."""
    kind: str
    detail: str
    block: Optional[int] = None
    inode: Optional[int] = None
    path: Optional[str] = None
    offset: Optional[int] = None


@dataclass(frozen=True)
class GroupDescriptor:
    group: int
    block_bitmap: int
    inode_bitmap: int
    inode_table: int
    free_blocks_count: int
    free_inodes_count: int
    used_dirs_count: int
    flags: int
    exclude_bitmap: int
    block_bitmap_csum: int
    inode_bitmap_csum: int
    itable_unused: int
    checksum: int
    raw: bytes = field(repr=False, compare=False)

    FLAG_INODE_UNINIT = 0x1
    FLAG_BLOCK_UNINIT = 0x2


@dataclass(frozen=True)
class Inode:
    """Decoded inode.  ``raw`` holds the full on-disk inode bytes."""
    ino: int
    mode: int
    file_type: str
    size: int
    uid: int
    gid: int
    links_count: int
    flags: int
    blocks_512: int
    generation: int
    file_acl: int
    atime: int
    atime_nsec: int
    ctime: int
    ctime_nsec: int
    mtime: int
    mtime_nsec: int
    crtime: Optional[int]
    crtime_nsec: Optional[int]
    dtime: int
    extra_isize: int
    raw: bytes = field(repr=False, compare=False)

    @property
    def mode_type_bits(self) -> int:
        return self.mode & 0xF000

    @property
    def is_regular(self) -> bool:
        return self.mode_type_bits == 0x8000

    @property
    def is_dir(self) -> bool:
        return self.mode_type_bits == 0x4000

    @property
    def is_symlink(self) -> bool:
        return self.mode_type_bits == 0xA000

    @property
    def is_inline_data(self) -> bool:
        return bool(self.flags & EXT4_INLINE_DATA_FL)

    @property
    def uses_extents(self) -> bool:
        return bool(self.flags & EXT4_EXTENTS_FL)

    @property
    def is_indexed_dir(self) -> bool:
        return bool(self.flags & EXT4_INDEX_FL)

    @property
    def is_encrypted(self) -> bool:
        return bool(self.flags & EXT4_ENCRYPT_FL)

    @property
    def deleted(self) -> bool:
        """Heuristic: an inode with dtime or zero link count may be deleted."""
        return self.dtime != 0 or self.links_count == 0

    def __str__(self) -> str:
        return ("inode %d type=%s mode=0%o size=%d uid=%d gid=%d links=%d flags=0x%x "
                "mtime=%d dtime=%d" % (self.ino, self.file_type, self.mode, self.size,
                                        self.uid, self.gid, self.links_count, self.flags,
                                        self.mtime, self.dtime))


@dataclass(frozen=True)
class Extent:
    """Decoded leaf extent (logical/physical block numbers, actual length)."""
    logical_block: int
    length_blocks: int
    physical_block: int
    initialized: bool

    @property
    def unwritten(self) -> bool:
        return not self.initialized


@dataclass(frozen=True)
class ExtentRun:
    """Raw leaf extent record, including its encoded ee_len."""
    logical_block: int
    physical_block: int
    ee_len: int
    initialized: bool
    length_blocks: int


@dataclass(frozen=True)
class MappedRun:
    logical_block: int
    length_blocks: int
    physical_block: Optional[int]
    state: str                         # 'written' | 'unwritten' | 'hole'


@dataclass(frozen=True)
class DirEntry:
    inode: int
    name: str
    raw_name: bytes = field(repr=False)
    file_type: int = 0
    file_type_name: str = "unknown"
    rec_len: int = 0
    name_len: int = 0
    block: Optional[int] = None
    offset: int = 0


@dataclass
class DirListing:
    entries: list[DirEntry]
    issues: list[Issue] = field(default_factory=list)

    def __iter__(self) -> Iterator[DirEntry]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def __getitem__(self, idx: int) -> DirEntry:
        return self.entries[idx]


@dataclass(frozen=True)
class WalkEntry:
    path: str
    parent_ino: int
    name: str
    raw_name: bytes = field(repr=False)
    ino: int = 0
    file_type: int = 0
    depth: int = 1
    inode: Optional[Inode] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class FileChunk:
    """A consecutive logical byte range of a file.

    kind:
      data      -- initialized, stored, non-zero block content
      zero      -- initialized, stored block whose bytes are all zero
      hole      -- sparse hole (unmapped logical block), zeros on read
      unwritten -- preallocated-unwritten extent, zeros on read; underlying
                   blocks hold stale data and are only exposed with raw flags
      missing   -- callback had no block; data is zeros when missing='zero',
                   or b'' when missing='include'
      inline    -- fast symlink / inline data stored in the inode
    """
    offset: int
    length: int
    data: bytes
    kind: str


@dataclass(frozen=True)
class ExportReport:
    file_size: int
    requested_start: int
    requested_end: int
    bytes_written: int
    chunks_written: int
    missing_ranges: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class JournalInfo:
    present: bool
    inode: Optional[int] = None
    external_device: Optional[int] = None
    magic: Optional[int] = None
    block_type: Optional[int] = None
    journal_block_size: Optional[int] = None
    sequence: Optional[int] = None
    maxlen: Optional[int] = None
    first: Optional[int] = None
    start: Optional[int] = None
    errno: Optional[int] = None
    feature_compat: Optional[int] = None
    feature_incompat: Optional[int] = None
    feature_ro_compat: Optional[int] = None
    reason: Optional[str] = None


# ---------------------------------------------------------------------------
# Main filesystem reader
# ---------------------------------------------------------------------------
class Ext4FS:
    """Lazy read-only ext2/3/4 reader backed by ``callback(block) -> bytes|None``.

    Only metadata that is actually needed is fetched.  No bitmap is trusted
    for allocation state; inodes/extents are followed directly, which is what
    makes partial recovery possible.
    """

    def __init__(self, callback: Callable[[int], Optional[bytes]], *,
                 probe: Optional[bytes] = None, block_size_hint: Optional[int] = None,
                 cache_blocks: int = 512, allow_unsupported_features: bool = False):
        if not callable(callback):
            raise TypeError("callback must be callable: block_number -> bytes|None")
        self.callback = callback
        self._cache: "OrderedDict[int, bytes]" = OrderedDict()
        self._cache_limit = max(0, int(cache_blocks))
        self._superblock_probe(probe, block_size_hint)
        sb = self.sb
        self.block_size = sb.block_size
        self.unsupported_features = list(sb.unsupported_incompat)
        if self.unsupported_features and not allow_unsupported_features:
            raise UnsupportedFilesystemError(
                "unsupported ext4 feature(s): %s; raw reads would be unreliable "
                "(pass allow_unsupported_features=True only to inspect metadata)"
                % ", ".join(self.unsupported_features))

    # -- construction / probing ------------------------------------------------
    def _bootstrap_read(self, block: int) -> Optional[bytes]:
        try:
            raw = self.callback(block)
        except Ext4Error:
            raise
        except Exception as exc:                 # noqa: BLE001 - wrap provider error
            raise CallbackError("block callback raised for block %d: %r" % (block, exc)) from exc
        if raw is None:
            return None
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise CallbackError("block callback returned %s for block %d, expected bytes or None"
                                % (type(raw).__name__, block))
        return bytes(raw)

    def _superblock_probe(self, probe: Optional[bytes], hint: Optional[int]) -> None:
        errors: list[str] = []
        sb: Optional[Superblock] = None
        first: Optional[bytes] = None
        if probe is not None:
            try:
                sb = parse_superblock(probe)
            except BadSuperblockError as exc:
                errors.append("probe: " + str(exc))
        else:
            try:
                first = self._bootstrap_read(0)
            except Ext4Error as exc:
                errors.append("block 0: " + str(exc))
            if first is not None:
                if len(first) >= 2048 and first[0x438:0x43A] == b"\x53\xef":
                    try:
                        cand = parse_superblock(first)
                        if hint is None or cand.block_size == hint:
                            sb = cand
                        else:
                            errors.append("block 0 superblock says block_size=%d, hint=%d"
                                          % (cand.block_size, hint))
                    except BadSuperblockError as exc:
                        errors.append("block 0: " + str(exc))
                elif len(first) >= 1024 and len(first) < 2048 and \
                        first[0x38:0x3A] == b"\x53\xef":
                    # Tolerate a provider that hands us the 1KiB superblock itself as block 0.
                    try:
                        cand = parse_superblock(first)
                        if hint is None or cand.block_size == hint:
                            sb = cand
                    except BadSuperblockError as exc:
                        errors.append("block 0 standalone: " + str(exc))
                elif len(first) >= 1080:
                    errors.append("block 0 has no magic 0xEF53 at 0x438 (len=%d)" % len(first))
                else:
                    errors.append("block 0 too short for primary superblock (len=%d)" % len(first))
            else:
                errors.append("block 0 unavailable (callback returned None)")

            if sb is None and (hint is None or hint == 1024):
                # 1KiB-block filesystems keep the primary superblock in block 1.
                try:
                    second = self._bootstrap_read(1)
                except Ext4Error as exc:
                    second = None
                    errors.append("block 1: " + str(exc))
                if second is not None and len(second) >= 1024 and \
                        second[0x38:0x3A] == b"\x53\xef":
                    try:
                        cand = parse_superblock(second)
                        if cand.block_size == 1024 and (hint is None or hint == 1024):
                            sb = cand
                    except BadSuperblockError as exc:
                        errors.append("block 1 superblock: " + str(exc))
                elif second is None:
                    errors.append("block 1 unavailable (1KiB-block probe)")
        if sb is None:
            raise BadSuperblockError("primary ext4 superblock not found: " + "; ".join(errors))
        self.sb = sb
        if self._cache_limit and sb.block_size > 1024 and first is not None and \
                len(first) == sb.block_size:
            if any(first[1080:1082]):
                self._cache[0] = first

    # -- low-level block access ------------------------------------------------
    def raw_block(self, block: int) -> Optional[bytes]:
        """Uncached, unvalidated provider result. None means unavailable."""
        if not isinstance(block, int) or isinstance(block, bool) or block < 0:
            raise ValueError("block number must be a non-negative int, got %r" % (block,))
        return self._bootstrap_read(block)

    def _read_data_block(self, block: int, purpose: str) -> Optional[bytes]:
        if block < 0 or block >= self.sb.blocks_count:
            raise BlockOutOfRangeError(block, self.sb.blocks_count, purpose)
        raw = self._bootstrap_read(block)
        if raw is None:
            return None
        if len(raw) != self.block_size:
            raise ShortBlockError(block, self.block_size, len(raw), purpose)
        return raw

    def _read_meta(self, block: int, purpose: str) -> bytes:
        """Read present, non-zero, full-length metadata; cached; strict errors."""
        if not isinstance(block, int) or isinstance(block, bool) or block < 0:
            raise CorruptMetadataError("invalid %s block number %r" % (purpose, block))
        if block >= self.sb.blocks_count:
            raise BlockOutOfRangeError(block, self.sb.blocks_count, purpose)
        cached = self._cache.get(block)
        if cached is not None:
            self._cache.move_to_end(block)
            return cached
        raw = self._bootstrap_read(block)
        if raw is None:
            raise MissingBlockError(block, purpose)
        if len(raw) != self.block_size:
            raise ShortBlockError(block, self.block_size, len(raw), purpose)
        if not any(raw):
            raise ZeroBlockError(block, purpose)
        if self._cache_limit:
            self._cache[block] = raw
            self._cache.move_to_end(block)
            while len(self._cache) > self._cache_limit:
                self._cache.popitem(last=False)
        return raw

    # -- block group descriptors ----------------------------------------------
    def get_group_desc(self, group: int) -> GroupDescriptor:
        """Read and decode one descriptor; supports 32/64-byte entries and hi words."""
        sb = self.sb
        if group < 0 or group >= sb.num_groups:
            raise InodeError("block group %d outside [0, %d)" % (group, sb.num_groups))
        if (sb.feature_incompat & INCOMPAT_META_BG):
            groups_per_block = self.block_size // sb.desc_size
            # The primary GDT is contiguous only through the first meta_bg.
            if sb.first_meta_bg and group >= sb.first_meta_bg * groups_per_block:
                raise UnsupportedFilesystemError(
                    "meta_bg group %d is stored outside the primary contiguous GDT; "
                    "this parser does not implement meta_bg lookup" % group)
        gdt_byte = sb.gdt_start_block * self.block_size + group * sb.desc_size
        blk = gdt_byte // self.block_size
        off = gdt_byte % self.block_size
        raw_block = self._read_meta(blk, "group descriptor table entry for group %d" % group)
        desc = raw_block[off:off + sb.desc_size]
        if len(desc) < sb.desc_size:
            raise CorruptMetadataError("group descriptor %d crosses block boundary" % group)
        block_bitmap = _u32(desc, 0x0)
        inode_bitmap = _u32(desc, 0x4)
        inode_table = _u32(desc, 0x8)
        free_blocks_lo = _u16(desc, 0xC)
        free_inodes_lo = _u16(desc, 0xE)
        used_dirs_lo = _u16(desc, 0x10)
        flags = _u16(desc, 0x12)
        exclude_lo = _u32(desc, 0x14)
        bb_csum_lo = _u16(desc, 0x18)
        ib_csum_lo = _u16(desc, 0x1A)
        itable_unused_lo = _u16(desc, 0x1C)
        checksum = _u16(desc, 0x1E)
        free_blocks = free_blocks_lo
        free_inodes = free_inodes_lo
        used_dirs = used_dirs_lo
        exclude = exclude_lo
        bb_csum = bb_csum_lo
        ib_csum = ib_csum_lo
        itable_unused = itable_unused_lo
        if sb.has_64bit and sb.desc_size >= 64:
            block_bitmap |= _u32(desc, 0x20) << 32
            inode_bitmap |= _u32(desc, 0x24) << 32
            inode_table |= _u32(desc, 0x28) << 32
            free_blocks |= _u16(desc, 0x2C) << 16
            free_inodes |= _u16(desc, 0x2E) << 16
            used_dirs |= _u16(desc, 0x30) << 16
            itable_unused |= _u16(desc, 0x32) << 16
            exclude |= _u32(desc, 0x34) << 32
            bb_csum |= _u16(desc, 0x38) << 16
            ib_csum |= _u16(desc, 0x3A) << 16
        return GroupDescriptor(group=group, block_bitmap=block_bitmap,
                               inode_bitmap=inode_bitmap, inode_table=inode_table,
                               free_blocks_count=free_blocks, free_inodes_count=free_inodes,
                               used_dirs_count=used_dirs, flags=flags,
                               exclude_bitmap=exclude, block_bitmap_csum=bb_csum,
                               inode_bitmap_csum=ib_csum, itable_unused=itable_unused,
                               checksum=checksum, raw=bytes(desc))

    # -- inodes ----------------------------------------------------------------
    def _raw_inode(self, ino: int) -> bytes:
        sb = self.sb
        if not isinstance(ino, int) or isinstance(ino, bool) or ino <= 0:
            raise InodeError("inode number must be a positive int, got %r" % (ino,))
        if ino > sb.inodes_count:
            raise InodeError("inode %d > s_inodes_count %d" % (ino, sb.inodes_count))
        group = (ino - 1) // sb.inodes_per_group
        index = (ino - 1) % sb.inodes_per_group
        gd = self.get_group_desc(group)
        if gd.inode_table == 0 or gd.inode_table >= sb.blocks_count:
            raise CorruptMetadataError("group %d has invalid inode_table block %d"
                                       % (group, gd.inode_table))
        byte_in_table = index * sb.inode_size
        blk = gd.inode_table + byte_in_table // self.block_size
        off = byte_in_table % self.block_size
        purpose = "inode table block for inode %d (group %d)" % (ino, group)
        raw = self._read_meta(blk, purpose)
        raw_inode = raw[off:off + sb.inode_size]
        if len(raw_inode) != sb.inode_size:
            raise CorruptMetadataError("inode %d crosses inode-table block boundary" % ino)
        return raw_inode

    def get_inode(self, ino: int) -> Inode:
        """Decode inode ``ino``. Unallocated/free slots raise InodeNotAllocatedError."""
        sb = self.sb
        raw = self._raw_inode(ino)
        mode = _u16(raw, 0x0)
        mode_bits = mode & 0xF000
        if not any(raw):
            raise InodeNotAllocatedError("inode %d is an all-zero (free) inode slot" % ino)
        if mode_bits == 0:
            raise InodeNotAllocatedError("inode %d has mode 0x%04x (not allocated)" % (ino, mode))
        file_type = _MODE_TYPES.get(mode_bits)
        if file_type is None:
            raise InodeError("inode %d has unknown file type bits 0%o (mode 0%o)"
                             % (ino, mode_bits, mode))
        linux_osd = sb.creator_os == 0
        uid = _u16(raw, 0x2)
        gid = _u16(raw, 0x18)
        size_lo = _u32(raw, 0x4)
        size_hi = _u32(raw, 0x6C)
        if file_type == "file" or (file_type == "dir" and sb.has_large_dir):
            size = size_lo | (size_hi << 32)
        else:
            size = size_lo
        blocks_lo = _u32(raw, 0x1C)
        blocks_hi = _u16(raw, 0x74) if linux_osd else 0
        blocks_512 = blocks_lo | (blocks_hi << 32)
        if linux_osd:
            uid |= _u16(raw, 0x78) << 16
            gid |= _u16(raw, 0x7A) << 16
        flags = _u32(raw, 0x20)
        file_acl = _u32(raw, 0x68)
        if sb.has_64bit and linux_osd:
            file_acl |= _u16(raw, 0x76) << 32
        generation = _u32(raw, 0x64)
        dtime = _u32(raw, 0x14)
        atime_lo, ctime_lo, mtime_lo = _u32(raw, 0x8), _u32(raw, 0xC), _u32(raw, 0x10)
        # Extra inode fields exist only beyond the 128-byte legacy inode.
        extra_raw = _u16(raw, 0x80) if sb.inode_size > 128 else 0
        max_extra = sb.inode_size - 128
        usable_extra = extra_raw if 0 <= extra_raw <= max_extra else 0
        extra_isize = extra_raw if 0 <= extra_raw <= max_extra else 0

        def extra_field(offset: int) -> Optional[int]:
            # offsets are relative to the start of the inode
            rel = offset - 128
            if rel < 0 or rel + 4 > usable_extra:
                return None
            return _u32(raw, offset)

        def hw_time(lo: int, extra: Optional[int]) -> tuple[int, int]:
            sec = _s32(lo)
            if extra is None:
                return sec, 0
            return sec + ((extra & 3) << 32), (extra >> 2) & 0x3FFFFFFF

        atime, atime_ns = hw_time(atime_lo, extra_field(0x8C))
        ctime, ctime_ns = hw_time(ctime_lo, extra_field(0x84))
        mtime, mtime_ns = hw_time(mtime_lo, extra_field(0x88))
        cr_lo = extra_field(0x90)
        cr_ex = extra_field(0x94)
        if cr_lo is not None:
            crtime, crtime_ns = hw_time(cr_lo, cr_ex)
        else:
            crtime, crtime_ns = None, None
        return Inode(ino=ino, mode=mode, file_type=file_type, size=size, uid=uid, gid=gid,
                     links_count=_u16(raw, 0x1A), flags=flags, blocks_512=blocks_512,
                     generation=generation, file_acl=file_acl, atime=atime,
                     atime_nsec=atime_ns, ctime=ctime, ctime_nsec=ctime_ns,
                     mtime=mtime, mtime_nsec=mtime_ns, crtime=crtime,
                     crtime_nsec=crtime_ns, dtime=dtime, extra_isize=extra_isize, raw=raw)

    def read_inode(self, ino: int) -> Inode:
        return self.get_inode(ino)

    # -- inline data (best effort; see README limitations) --------------------
    def _inline_region(self, inode: Inode) -> tuple[int, int]:
        """Return (start_offset_in_inode_raw, value_size) for system.data.

        The value lives in the remaining inode bytes; an optional e_value_inum
        would point the value at an external inode instead and is rejected.
        """
        raw = inode.raw
        sb = self.sb
        if not (sb.feature_incompat & INCOMPAT_INLINE_DATA):
            raise InlineDataError("inode %d has INLINE_DATA flag but filesystem lacks inline_data"
                                  % inode.ino)
        if sb.inode_size <= 128:
            raise InlineDataError("inode %d inline data needs inode_size > 128" % inode.ino)
        base = 0x80 + inode.extra_isize
        if inode.extra_isize < 4 or base + 4 > sb.inode_size:
            raise InlineDataError("inode %d has no in-inode xattr area (extra_isize=%d)"
                                  % (inode.ino, inode.extra_isize))
        magic = _u32(raw, base)
        if magic != EXT4_XATTR_MAGIC:
            raise InlineDataError("inode %d ibody xattr magic is 0x%08x, expected 0x%08x"
                                  % (inode.ino, magic, EXT4_XATTR_MAGIC))
        off = base + 4
        while off + 4 <= sb.inode_size:
            if raw[off:off + 4] == b"\x00\x00\x00\x00":
                break
            if off + 16 > sb.inode_size:
                raise InlineDataError("inode %d xattr entry header is truncated" % inode.ino)
            name_len = raw[off]
            name_index = raw[off + 1]
            value_off = _u16(raw, off + 2)
            value_inum = _u32(raw, off + 4)
            value_size = _u32(raw, off + 8)
            ent_len = 16 + ((name_len + 3) & ~3)
            if name_len == 0 or off + ent_len > sb.inode_size:
                raise InlineDataError("inode %d has malformed xattr entry at inode offset 0x%x"
                                      % (inode.ino, off))
            name = raw[off + 16:off + 16 + name_len]
            if name_index == EXT4_XATTR_INDEX_SYSTEM and name == b"data":
                if value_inum:
                    raise InlineDataError("inode %d system.data is stored out of line in inode %d"
                                          % (inode.ino, value_inum))
                pos = base + 4 + value_off
                if pos < off + ent_len or pos + value_size > sb.inode_size:
                    raise InlineDataError("inode %d system.data size %d exceeds ibody space %d"
                                          % (inode.ino, value_size, sb.inode_size - off - ent_len))
                return pos, value_size
            off += ent_len
        raise InlineDataError("inode %d has INLINE_DATA flag but no system.data xattr" % inode.ino)

    def _inline_bytes(self, inode: Inode) -> bytes:
        # ext4 inline data is split: the first EXT4_MIN_INLINE_DATA_SIZE (60)
        # bytes live in i_block; the remainder lives in the system.data xattr.
        head = bytes(inode.raw[0x28:0x64])
        try:
            pos, size = self._inline_region(inode)
        except InlineDataError:
            # A tiny inline file/dir may fit entirely in i_block with no xattr.
            if len(head) >= inode.size:
                return head
            raise
        return head + bytes(inode.raw[pos:pos + size])

    # -- extents ---------------------------------------------------------------
    @staticmethod
    def _parse_extent_header(buf: bytes, offset: int, inode_no: int) -> tuple[int, int, int, int]:
        if offset + 12 > len(buf):
            raise CorruptExtentError("inode %d: truncated extent header at buffer offset %d"
                                     % (inode_no, offset))
        magic, entries, max_entries, depth, generation = struct.unpack_from("<HHHHI", buf, offset)
        if magic != EXT4_EXT_MAGIC:
            raise CorruptExtentError("inode %d: extent header magic 0x%04x at offset %d, expected 0xf30a"
                                     % (inode_no, magic, offset))
        if depth > MAX_EXTENT_DEPTH:
            raise CorruptExtentError("inode %d: extent depth %d exceeds safety limit %d"
                                     % (inode_no, depth, MAX_EXTENT_DEPTH))
        return entries, max_entries, depth, generation

    def extent_runs(self, inode_or_ino: int | Inode) -> list[ExtentRun]:
        """Return raw leaf extents decoded from the inode's extent tree."""
        inode = self._coerce_inode(inode_or_ino)
        if not inode.uses_extents:
            raise ExtentError("inode %d does not have EXTENTS_FL set" % inode.ino)
        root = inode.raw[0x28:0x64]
        result: list[ExtentRun] = []
        visited: set[int] = set()
        max_root_entries = (60 - 12) // 12
        max_node_entries = (self.block_size - 12) // 12

        def walk_node(buf: bytes, is_root: bool, expected_depth: Optional[int],
                      where: str) -> None:
            entries, max_entries, depth, _generation = self._parse_extent_header(buf, 0, inode.ino)
            allowed = max_root_entries if is_root else max_node_entries
            if max_entries > allowed:
                raise CorruptExtentError("inode %d %s: eh_max=%d exceeds capacity %d"
                                         % (inode.ino, where, max_entries, allowed))
            if entries > max_entries:
                raise CorruptExtentError("inode %d %s: eh_entries=%d > eh_max=%d"
                                         % (inode.ino, where, entries, max_entries))
            if expected_depth is not None and depth != expected_depth:
                raise CorruptExtentError("inode %d %s: extent node depth %d, expected %d"
                                         % (inode.ino, where, depth, expected_depth))
            if 12 + entries * 12 > len(buf):
                raise CorruptExtentError("inode %d %s: %d entries do not fit in %d bytes"
                                         % (inode.ino, where, entries, len(buf)))
            if depth == 0:
                for i in range(entries):
                    off = 12 + i * 12
                    ee_block, ee_len, ee_start_hi, ee_start_lo = struct.unpack_from("<IHHI", buf, off)
                    if ee_len == 0:
                        raise CorruptExtentError("inode %d %s: leaf entry %d has ee_len=0"
                                                 % (inode.ino, where, i))
                    # Linux ext4_ext_is_unwritten(): ee_len > 32768.
                    # ee_len == 0x8000 is initialized length 32768.
                    unwritten = ee_len > EXT2_EXTENT_MAX_LEN
                    actual_len = ee_len - EXT2_EXTENT_MAX_LEN if unwritten else ee_len
                    physical = (ee_start_hi << 32) | ee_start_lo
                    if actual_len == 0:
                        raise CorruptExtentError("inode %d %s: leaf entry %d has actual length 0"
                                                 % (inode.ino, where, i))
                    if ee_block + actual_len > 0x100000000:
                        raise CorruptExtentError("inode %d %s: extent logical range overflows 32 bits"
                                                 % (inode.ino, where))
                    if physical + actual_len > self.sb.blocks_count:
                        raise CorruptExtentError(
                            "inode %d %s: extent physical range [%d, %d) outside fs blocks_count %d"
                            % (inode.ino, where, physical, physical + actual_len,
                               self.sb.blocks_count))
                    result.append(ExtentRun(ee_block, physical, ee_len, not unwritten, actual_len))
            else:
                prev_logical: Optional[int] = None
                for i in range(entries):
                    off = 12 + i * 12
                    ei_block, leaf_lo, leaf_hi, _unused = struct.unpack_from("<IIHH", buf, off)
                    child = leaf_lo | (leaf_hi << 32)
                    if prev_logical is not None and ei_block < prev_logical:
                        raise CorruptExtentError("inode %d %s: index ei_block values not sorted"
                                                 % (inode.ino, where))
                    prev_logical = ei_block
                    if child == 0 or child >= self.sb.blocks_count:
                        raise CorruptExtentError("inode %d %s: extent index %d points to invalid block %d"
                                                 % (inode.ino, where, i, child))
                    if child in visited:
                        raise ExtentCycleError("inode %d: extent index block %d visited twice "
                                               "(cycle or shared subtree)" % (inode.ino, child))
                    visited.add(child)
                    child_buf = self._read_meta(child, "extent index block of inode %d at depth %d"
                                                % (inode.ino, depth))
                    before = len(result)
                    walk_node(child_buf, False, depth - 1, "index block %d" % child)
                    if len(result) > before and result[before].logical_block != ei_block:
                        raise CorruptExtentError(
                            "inode %d %s: index[%d].ei_block=%d but child first extent ee_block=%d"
                            % (inode.ino, where, i, ei_block, result[before].logical_block))

        walk_node(root, True, None, "inode root")
        # Leaves must be globally sorted and non-overlapping.
        prev_end = 0
        for run in result:
            if run.logical_block < prev_end:
                raise CorruptExtentError("inode %d: extents overlap or are out of order at logical block %d"
                                         % (inode.ino, run.logical_block))
            prev_end = run.logical_block + run.length_blocks
        return result

    def extents(self, inode_or_ino: int | Inode) -> list[Extent]:
        """Return decoded extents (holes between extents are not listed)."""
        inode = self._coerce_inode(inode_or_ino)
        return [Extent(r.logical_block, r.length_blocks, r.physical_block, r.initialized)
                for r in self.extent_runs(inode)]

    # -- block mapping (extents / indirect / inline) ---------------------------
    def _file_blocks(self, inode: Inode) -> int:
        if inode.size <= 0:
            return 0
        return (inode.size + self.block_size - 1) // self.block_size

    def _fast_symlink(self, inode: Inode) -> bool:
        return (inode.is_symlink and not inode.is_inline_data and
                inode.blocks_512 == 0 and inode.size <= 60)

    def _indirect_array(self, block: int, level: int, inode: Inode) -> tuple[int, ...]:
        raw = self._read_meta(block, "level-%d indirect block of inode %d" % (level, inode.ino))
        count = self.block_size // 4
        return struct.unpack("<%dI" % count, raw[:count * 4])

    def _iter_indirect_runs(self, inode: Inode, limit_blocks: int) -> Iterator[MappedRun]:
        bs = self.block_size
        P = bs // 4
        pointers = struct.unpack_from("<15I", inode.raw, 0x28)

        def emit(start: int, count: int, phys: Optional[int], state: str) -> Iterator[MappedRun]:
            if start >= limit_blocks or count <= 0:
                return
            count = min(count, limit_blocks - start)
            yield MappedRun(start, count, phys, state)

        def walk_array(arr: tuple[int, ...], level: int, logical_start: int,
                       span: int) -> Iterator[MappedRun]:
            for idx, ptr in enumerate(arr):
                start = logical_start + idx * span
                if start >= limit_blocks:
                    break
                if ptr == 0:
                    yield from emit(start, span, None, "hole")
                elif ptr >= self.sb.blocks_count:
                    raise BlockOutOfRangeError(ptr, self.sb.blocks_count,
                                               "level-%d indirect pointer of inode %d" % (level, inode.ino))
                elif level == 1:
                    yield from emit(start, 1, ptr, "written")
                else:
                    child = self._indirect_array(ptr, level, inode)
                    yield from walk_array(child, level - 1, start, span // P)

        for idx in range(12):
            ptr = pointers[idx]
            if idx >= limit_blocks:
                break
            if ptr == 0:
                yield from emit(idx, 1, None, "hole")
            elif ptr >= self.sb.blocks_count:
                raise BlockOutOfRangeError(ptr, self.sb.blocks_count,
                                           "direct pointer of inode %d" % inode.ino)
            else:
                yield from emit(idx, 1, ptr, "written")
        region_start = 12
        for level in (1, 2, 3):
            top = pointers[11 + level]
            span = P ** level
            if region_start >= limit_blocks:
                break
            if top == 0:
                yield from emit(region_start, span, None, "hole")
            elif top >= self.sb.blocks_count:
                raise BlockOutOfRangeError(top, self.sb.blocks_count,
                                           "level-%d root pointer of inode %d" % (level, inode.ino))
            else:
                arr = self._indirect_array(top, level, inode)
                yield from walk_array(arr, level, region_start, P ** (level - 1))
            region_start += span

    def _iter_runs(self, inode: Inode) -> Iterator[MappedRun]:
        """Yield mapped/hole/unwritten runs covering [0, ceil(size/blocksize))."""
        if inode.size < 0:
            raise CorruptMetadataError("inode %d has negative size" % inode.ino)
        limit_blocks = self._file_blocks(inode)
        if limit_blocks == 0:
            return
        if inode.is_inline_data or self._fast_symlink(inode):
            raise ExtentError("inode %d stores data inline/fast-symlink, not in blocks" % inode.ino)
        if inode.uses_extents:
            exts = self.extents(inode)
            cursor = 0
            for ext in exts:
                if ext.logical_block >= limit_blocks:
                    break
                if ext.logical_block > cursor:
                    yield MappedRun(cursor, ext.logical_block - cursor, None, "hole")
                count = min(ext.length_blocks, limit_blocks - ext.logical_block)
                yield MappedRun(ext.logical_block, count, ext.physical_block,
                                "written" if ext.initialized else "unwritten")
                cursor = ext.logical_block + ext.length_blocks
            if cursor < limit_blocks:
                yield MappedRun(cursor, limit_blocks - cursor, None, "hole")
        else:
            # Merge runs with same state and contiguous logical/physical addresses.
            pending: Optional[MappedRun] = None
            for run in self._iter_indirect_runs(inode, limit_blocks):
                if pending is not None and run.state == pending.state and \
                        pending.logical_block + pending.length_blocks == run.logical_block:
                    if run.state == "written":
                        if pending.physical_block is not None and run.physical_block == \
                                pending.physical_block + pending.length_blocks:
                            pending = MappedRun(pending.logical_block,
                                                pending.length_blocks + run.length_blocks,
                                                pending.physical_block, pending.state)
                            continue
                    else:
                        pending = MappedRun(pending.logical_block,
                                            pending.length_blocks + run.length_blocks,
                                            None, pending.state)
                        continue
                if pending is not None:
                    yield pending
                pending = run
            if pending is not None:
                yield pending

    def iter_mapped_runs(self, inode_or_ino: int | Inode) -> Iterator[MappedRun]:
        """Yield block runs: written data, unwritten extents and sparse holes."""
        inode = self._coerce_inode(inode_or_ino)
        return self._iter_runs(inode)

    def map_logical_block(self, inode_or_ino: int | Inode, logical_block: int) -> Optional[MappedRun]:
        """Map one logical block; returns None beyond EOF / for inline inodes."""
        inode = self._coerce_inode(inode_or_ino)
        if logical_block < 0:
            raise ValueError("logical_block must be >= 0")
        if logical_block >= self._file_blocks(inode):
            return None
        if inode.is_inline_data or self._fast_symlink(inode):
            return None
        for run in self._iter_runs(inode):
            if run.logical_block <= logical_block < run.logical_block + run.length_blocks:
                off = logical_block - run.logical_block
                return MappedRun(logical_block, 1,
                                 run.physical_block + off if run.physical_block is not None else None,
                                 run.state)
        return None

    # -- file data -------------------------------------------------------------
    def _coerce_inode(self, obj: int | Inode) -> Inode:
        if isinstance(obj, Inode):
            return obj
        if isinstance(obj, int) and not isinstance(obj, bool):
            return self.get_inode(obj)
        raise TypeError("expected an Inode or positive inode number, got %r" % (type(obj).__name__,))

    def _coerce_target(self, target: int | Inode | str | bytes, *, follow: bool = True) -> Inode:
        if isinstance(target, Inode):
            return target
        if isinstance(target, int) and not isinstance(target, bool):
            return self.get_inode(target)
        if isinstance(target, (str, bytes)):
            return self.stat(target, follow_symlinks=follow)
        raise TypeError("expected path, inode number, or Inode")

    def iter_file_chunks(self, file: int | Inode | str | bytes, *, start: int = 0,
                         end: Optional[int] = None, missing: str = "raise",
                         max_hole_chunk: int = _DEFAULT_HOLE_CHUNK) -> Iterator[FileChunk]:
        """Yield logical file content as FileChunk records (see FileChunk.kind).

        start/end are byte offsets; end defaults to and is capped at i_size.
        missing: 'raise' (default), 'zero' (emit kind='missing' zeros), or
        'include' (emit kind='missing' with data=b'').  Sparse/unwritten holes
        are always semantic zeros and are bounded per chunk by max_hole_chunk.
        """
        if missing not in ("raise", "zero", "include"):
            raise ValueError("missing must be 'raise', 'zero', or 'include'")
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            raise ValueError("start must be a non-negative integer")
        if end is not None and (not isinstance(end, int) or isinstance(end, bool) or end < 0):
            raise ValueError("end must be None or a non-negative integer")
        if max_hole_chunk <= 0:
            raise ValueError("max_hole_chunk must be positive")
        inode = self._coerce_target(file, follow=True)
        size = inode.size
        limit = size if end is None else min(end, size)
        if start >= limit:
            return
        bs = self.block_size
        where = "inode %d" % inode.ino

        def yield_zeros(offset: int, length: int, kind: str) -> Iterator[FileChunk]:
            while length > 0:
                n = min(length, max_hole_chunk)
                yield FileChunk(offset, n, b"\x00" * n, kind)
                offset += n
                length -= n

        if self._fast_symlink(inode) or inode.is_inline_data:
            if self._fast_symlink(inode):
                stored = bytes(inode.raw[0x28:0x28 + min(size, 60)])
            else:
                stored = self._inline_bytes(inode)
                if inode.is_dir:
                    raise Ext4NotADirectoryError("cannot read inline directory %d as a file stream"
                                                 % inode.ino)
            if len(stored) < size:
                raise InlineDataError("%s: inline storage holds %d bytes but i_size=%d"
                                      % (where, len(stored), size))
            if len(stored) < limit:
                raise InlineDataError("%s: inline storage truncated at %d < %d"
                                      % (where, len(stored), limit))
            yield FileChunk(start, limit - start, stored[start:limit], "inline")
            return

        for run in self._iter_runs(inode):
            if run.state in ("hole", "unwritten"):
                byte_begin = run.logical_block * bs
                byte_end = min((run.logical_block + run.length_blocks) * bs, size, limit)
                a = max(byte_begin, start)
                if a < byte_end:
                    yield from yield_zeros(a, byte_end - a, run.state)
                continue
            assert run.physical_block is not None
            first_lb = max(run.logical_block, start // bs)
            last_lb_excl = min(run.logical_block + run.length_blocks, (limit + bs - 1) // bs)
            for lb in range(first_lb, last_lb_excl):
                phys = run.physical_block + (lb - run.logical_block)
                block_offset = lb * bs
                a = max(start, block_offset)
                b = min(limit, block_offset + bs, size)
                if a >= b:
                    continue
                purpose = "logical block %d (bytes %d..%d) of inode %d" % (
                    lb, block_offset, block_offset + bs - 1, inode.ino)
                raw = self._read_data_block(phys, purpose)
                length = b - a
                if raw is None:
                    if missing == "raise":
                        raise MissingBlockError(phys, purpose,
                                                "callback returned None; logical byte offset %d" % a)
                    if missing == "zero":
                        yield FileChunk(a, length, b"\x00" * length, "missing")
                    else:
                        yield FileChunk(a, length, b"", "missing")
                    continue
                piece = raw[a - block_offset:b - block_offset]
                yield FileChunk(a, length, piece, "zero" if not any(piece) else "data")

    def read_file_range(self, file: int | Inode | str | bytes, offset: int = 0,
                        length: Optional[int] = None, *, missing: str = "raise") -> bytes:
        """Read [offset, offset+length) as bytes; sparse/unwritten regions zero-fill.

        length=None reads to EOF.  missing='zero' substitutes zeros for missing
        physical blocks; default missing='raise' raises MissingBlockError.
        Result is shorter only if the requested range extends beyond EOF.
        """
        if missing not in ("raise", "zero"):
            raise ValueError("missing must be 'raise' or 'zero'")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        if length is not None and (not isinstance(length, int) or isinstance(length, bool)
                                   or length < 0):
            raise ValueError("length must be None or a non-negative integer")
        inode = self._coerce_target(file, follow=True)
        end = None if length is None else offset + length
        if length == 0:
            return b""
        parts = [chunk.data for chunk in self.iter_file_chunks(
            inode, start=offset, end=end, missing=missing)]
        return b"".join(parts)

    def open_file(self, file: int | Inode | str | bytes) -> "FileReader":
        """Return a seekable, read-only file object over the inode's content."""
        inode = self._coerce_target(file, follow=True)
        if not (inode.is_regular or inode.is_symlink):
            raise Ext4Error("inode %d is %s, not a regular file" % (inode.ino, inode.file_type))
        return FileReader(self, inode)

    def export_file(self, file: int | Inode | str | bytes,
                    write: Callable[[bytes], Any] | Any, *, start: int = 0,
                    end: Optional[int] = None, on_missing: str = "raise") -> ExportReport:
        """Stream logical file bytes to callback or file-like sink .write(bytes).

        on_missing: 'raise' (default) -> MissingBlockError at the gap;
        'zero' -> write zeros for the missing block, report its range;
        'skip' -> omit the missing block (output shifts!), report its range.
        Sparse/unwritten holes are always exported as zeros.  A sink returning
        None or the written count is accepted; partial writes are completed.
        """
        if on_missing not in ("raise", "zero", "skip"):
            raise ValueError("on_missing must be 'raise', 'zero', or 'skip'")
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            raise ValueError("start must be a non-negative integer")
        if end is not None and (not isinstance(end, int) or isinstance(end, bool) or end < 0):
            raise ValueError("end must be None or a non-negative integer")
        inode = self._coerce_target(file, follow=True)
        size = inode.size
        req_end = size if end is None else min(end, size)
        if callable(write):
            sink = write
        elif hasattr(write, "write") and callable(write.write):
            sink = write.write
        else:
            raise TypeError("write must be callable or a file-like object with .write()")
        mode = {"raise": "raise", "zero": "zero", "skip": "include"}[on_missing]
        written = 0
        chunks_written = 0
        missing_ranges: list[tuple[int, int]] = []
        if start < req_end:
            for chunk in self.iter_file_chunks(inode, start=start, end=req_end, missing=mode):
                if chunk.kind == "missing":
                    missing_ranges.append((chunk.offset, chunk.length))
                    if on_missing == "skip":
                        continue
                view = memoryview(chunk.data)
                done = 0
                while done < len(view):
                    res = sink(view[done:])
                    if res is None:
                        done = len(view)
                    elif isinstance(res, int) and not isinstance(res, bool):
                        if res <= 0:
                            raise IOError("sink accepted no bytes while exporting inode %d" % inode.ino)
                        done += res
                    else:
                        raise TypeError("sink .write() must return None or an int byte count")
                written += len(view)
                chunks_written += 1
                del view
        return ExportReport(file_size=size, requested_start=start, requested_end=req_end,
                            bytes_written=written, chunks_written=chunks_written,
                            missing_ranges=tuple(missing_ranges))

    # -- symlinks --------------------------------------------------------------
    def readlink(self, link: int | Inode | str | bytes, *, dir_ino: int = EXT4_ROOT_INO) -> bytes:
        """Return raw symlink target bytes (not NUL terminated)."""
        if isinstance(link, Inode):
            inode = link
        elif isinstance(link, int) and not isinstance(link, bool):
            inode = self.get_inode(link)
        elif isinstance(link, (str, bytes)):
            ino = self.resolve(link, dir_ino=dir_ino, follow_final_symlink=False)
            inode = self.get_inode(ino)
        else:
            raise TypeError("expected path, inode number, or Inode")
        if not inode.is_symlink:
            raise NotASymlinkError("inode %d is %s, not a symlink" % (inode.ino, inode.file_type))
        if self._fast_symlink(inode):
            return bytes(inode.raw[0x28:0x28 + inode.size])
        if inode.is_inline_data:
            stored = self._inline_bytes(inode)
            if len(stored) < inode.size:
                raise InlineDataError("inline symlink inode %d is truncated" % inode.ino)
            return stored[:inode.size]
        return self.read_file_range(inode, 0, inode.size)

    # -- directories -----------------------------------------------------------
    @staticmethod
    def _issue_from_error(exc: Exception, *, inode: Optional[int] = None,
                          path: Optional[str] = None) -> Issue:
        if isinstance(exc, MissingBlockError):
            kind = "missing_block"
        elif isinstance(exc, ZeroBlockError):
            kind = "zero_block"
        elif isinstance(exc, ShortBlockError):
            kind = "short_block"
        elif isinstance(exc, CallbackError):
            kind = "callback_error"
        else:
            kind = "corrupt_metadata"
        block = getattr(exc, "block", None)
        return Issue(kind=kind, detail=str(exc), block=block, inode=inode, path=path)

    def _parse_dirents(self, buf: bytes, valid_len: int, *, inode: Inode, block_no: Optional[int],
                       entries: list[DirEntry], issues: list[Issue], flags: int = 0) -> None:
        """Parse a linear ext2/3/4 directory byte region.

        flags bit 1: htree root (only dot and dotdot are entries in this block).
        """
        has_filetype = self.sb.has_filetype
        off = 0
        parsed = 0
        while off + 8 <= valid_len:
            ino = _u32(buf, off)
            rec_len = _u16(buf, off + 4)
            if has_filetype:
                name_len = buf[off + 6]
                ftype = buf[off + 7]
            else:
                name_len = _u16(buf, off + 6)
                ftype = 0
            if rec_len < 8 or (rec_len & 3) != 0 or off + rec_len > valid_len:
                issues.append(Issue("corrupt_directory_record",
                                    "invalid rec_len=%d at block offset %d (valid_len=%d)"
                                    % (rec_len, off, valid_len), block=block_no, inode=inode.ino,
                                    offset=off))
                return
            if name_len > rec_len - 8:
                issues.append(Issue("corrupt_directory_record",
                                    "name_len=%d exceeds rec_len=%d at block offset %d"
                                    % (name_len, rec_len, off), block=block_no, inode=inode.ino,
                                    offset=off))
                return
            if ino != 0 and name_len > 0:
                raw_name = bytes(buf[off + 8:off + 8 + name_len])
                entries.append(DirEntry(inode=ino, name=_decode_name(raw_name), raw_name=raw_name,
                                        file_type=ftype,
                                        file_type_name=_DIRENT_TYPES.get(ftype, "unknown"),
                                        rec_len=rec_len, name_len=name_len, block=block_no,
                                        offset=off))
            off += rec_len
            parsed += 1
            if flags & 1 and parsed >= 2:
                break
        if parsed == 0:
            issues.append(Issue("corrupt_directory_record",
                                "no directory records found in %d valid bytes" % valid_len,
                                block=block_no, inode=inode.ino))

    def read_dir(self, target: int | Inode | str | bytes, *, strict: bool = False) -> DirListing:
        """Scan a directory's data blocks; htree index blocks are ignored and
        leaf data blocks scanned linearly.  Recoverable problems go to .issues
        (or raise when strict=True)."""
        inode = self._coerce_target(target, follow=True)
        if not inode.is_dir:
            raise Ext4NotADirectoryError("inode %d is %s, not a directory"
                                         % (inode.ino, inode.file_type))
        entries: list[DirEntry] = []
        issues: list[Issue] = []
        if inode.is_inline_data:
            try:
                value = self._inline_bytes(inode)
                if inode.size > len(value):
                    raise InlineDataError("inline directory %d has %d bytes but i_size=%d"
                                          % (inode.ino, len(value), inode.size))
                value = value[:inode.size]
                # Inline directory value: 4-byte parent inode, then dirents.
                if len(value) < 4:
                    raise InlineDataError("inline directory %d is shorter than its 4-byte header"
                                          % inode.ino)
                self._parse_dirents(value[4:], len(value) - 4, inode=inode, block_no=None,
                                    entries=entries, issues=issues)
            except Ext4Error as exc:
                if strict:
                    raise
                issues.append(self._issue_from_error(exc, inode=inode.ino))
            return DirListing(entries, issues)

        sb = self.sb
        bs = self.block_size
        htree = inode.is_indexed_dir and sb.has_dir_index
        file_blocks = self._file_blocks(inode)
        try:
            runs = self._iter_runs(inode)
            for run in runs:
                for lb in range(run.logical_block, run.logical_block + run.length_blocks):
                    if lb >= file_blocks:
                        break
                    if run.state != "written":
                        try:
                            raise CorruptMetadataError(
                                "directory inode %d logical block %d is %s (not stored data)"
                                % (inode.ino, lb, run.state))
                        except Ext4Error as exc:
                            if strict:
                                raise
                            issues.append(self._issue_from_error(exc, inode=inode.ino))
                        continue
                    phys = run.physical_block + (lb - run.logical_block)
                    purpose = "directory data block (logical block %d) of inode %d" % (lb, inode.ino)
                    try:
                        raw = self._read_data_block(phys, purpose)
                        if raw is None:
                            raise MissingBlockError(phys, purpose)
                        if not any(raw):
                            raise ZeroBlockError(phys, purpose)
                    except Ext4Error as exc:
                        if strict:
                            raise
                        issues.append(self._issue_from_error(exc, inode=inode.ino))
                        continue
                    if htree and lb == 0:
                        before = len(issues)
                        self._parse_dirents(raw, bs, inode=inode, block_no=phys,
                                            entries=entries, issues=issues, flags=1)
                        if strict and len(issues) > before:
                            raise CorruptMetadataError(issues[-1].detail)
                        continue
                    if htree and self._looks_like_dx_node(raw, phys):
                        continue
                    valid_len = min(bs, inode.size - lb * bs)
                    before = len(issues)
                    self._parse_dirents(raw, valid_len, inode=inode, block_no=phys,
                                        entries=entries, issues=issues)
                    if strict and len(issues) > before:
                        raise CorruptMetadataError(issues[-1].detail)
        except Ext4Error as exc:
            if strict:
                raise
            issues.append(self._issue_from_error(exc, inode=inode.ino))
        if inode.is_encrypted:
            issues.append(Issue("encrypted_directory",
                                "inode %d has EXT4_ENCRYPT_FL; names are ciphertext" % inode.ino,
                                inode=inode.ino))
        return DirListing(entries, issues)

    def _looks_like_dx_node(self, raw: bytes, phys: int) -> bool:
        """Interior htree node: fake dirent with inode=0 rec_len=blocksize name_len=0."""
        if len(raw) < 8:
            return False
        ino = _u32(raw, 0)
        rec_len = _u16(raw, 4)
        if self.sb.has_filetype:
            name_len = raw[6]
        else:
            name_len = _u16(raw, 6)
        return ino == 0 and rec_len == self.block_size and name_len == 0

    def list_dir(self, target: int | Inode | str | bytes, *, strict: bool = False) -> DirListing:
        return self.read_dir(target, strict=strict)

    # -- path resolution -------------------------------------------------------
    @staticmethod
    def _path_to_str(path: str | bytes) -> str:
        if isinstance(path, bytes):
            return _decode_name(path)
        if isinstance(path, str):
            return path
        raise TypeError("path must be str or bytes")

    def resolve(self, path: str | bytes, *, dir_ino: int = EXT4_ROOT_INO,
                follow_final_symlink: bool = True, max_symlinks: int = 40) -> int:
        """Resolve a path relative to dir_ino (absolute paths start at root inode 2).

        Only live directory records are used.  Symlink targets are followed up
        to max_symlinks expansions; absolute targets restart at root.
        """
        text = self._path_to_str(path)
        if "\x00" in text:
            raise ValueError("path contains NUL")
        absolute = text.startswith("/")
        comps = [c for c in text.split("/") if c not in ("", ".")]
        cur = EXT4_ROOT_INO if absolute else dir_ino
        if not isinstance(cur, int) or isinstance(cur, bool):
            raise TypeError("dir_ino must be an int")
        symlinks = 0

        def lookup(dir_ino: int, name: str) -> Optional[DirEntry]:
            """Tolerant lookup: a hit wins even if other dir blocks are lost;
            a miss in a damaged directory is not misreported as 'not found'."""
            listing = self.read_dir(dir_ino, strict=False)
            found = next((e for e in listing.entries if e.name == name), None)
            if found is not None:
                return found
            for issue in listing.issues:
                if issue.kind in ("missing_block", "zero_block", "short_block",
                                  "callback_error"):
                    if issue.kind == "missing_block":
                        raise MissingBlockError(issue.block, "directory inode %d lookup of %r"
                                                % (dir_ino, name) + ": " + issue.detail)
                    if issue.kind == "zero_block":
                        raise ZeroBlockError(issue.block, "directory inode %d lookup of %r"
                                             % (dir_ino, name) + ": " + issue.detail)
                    raise CorruptMetadataError(
                        "cannot decide %r in damaged directory inode %d: %s"
                        % (name, dir_ino, issue.detail))
                if issue.kind in ("corrupt_directory_record", "corrupt_metadata"):
                    raise CorruptMetadataError(
                        "directory inode %d is damaged (%s); %r was not found before the damage"
                        % (dir_ino, issue.detail, name))
            return None

        while comps:
            comp = comps.pop(0)
            if comp == "..":
                if cur == EXT4_ROOT_INO:
                    continue
                parent_entry = lookup(cur, "..")
                parent = parent_entry.inode if parent_entry is not None else None
                if parent is None:
                    raise CorruptMetadataError("directory inode %d has no '..' entry" % cur)
                cur = parent
                continue
            parent_inode = self.get_inode(cur)
            if not parent_inode.is_dir:
                raise Ext4NotADirectoryError("inode %d ('%s' component parent) is not a directory"
                                             % (cur, comp))
            entry = lookup(cur, comp)
            if entry is None:
                raise PathNotFoundError("path component %r not found in directory inode %d (path=%r)"
                                        % (comp, cur, text))
            child_inode = self.get_inode(entry.inode)
            is_last = not comps
            if child_inode.is_symlink and (follow_final_symlink or not is_last):
                symlinks += 1
                if symlinks > max_symlinks:
                    raise SymlinkLoopError("too many symlink expansions (>%d) resolving %r"
                                           % (max_symlinks, text))
                target = _decode_name(self.readlink(child_inode))
                if target == "":
                    raise SymlinkError("symlink inode %d has empty target" % child_inode.ino)
                target_comps = [c for c in target.split("/") if c not in ("", ".")]
                if target.startswith("/"):
                    cur = EXT4_ROOT_INO
                comps = target_comps + comps
                continue
            cur = entry.inode
            if not is_last and not child_inode.is_dir:
                raise Ext4NotADirectoryError("inode %d (%r) is %s, not a directory"
                                             % (child_inode.ino, comp, child_inode.file_type))
        inode = self.get_inode(cur)
        if text.endswith("/") and not inode.is_dir:
            raise Ext4NotADirectoryError("path %r has a trailing slash but inode %d is %s"
                                         % (text, inode.ino, inode.file_type))
        return cur

    def stat(self, path: str | bytes, *, follow_symlinks: bool = True,
             dir_ino: int = EXT4_ROOT_INO) -> Inode:
        return self.get_inode(self.resolve(path, dir_ino=dir_ino,
                                           follow_final_symlink=follow_symlinks))

    def lstat(self, path: str | bytes, *, dir_ino: int = EXT4_ROOT_INO) -> Inode:
        return self.stat(path, follow_symlinks=False, dir_ino=dir_ino)

    # -- recursive walk --------------------------------------------------------
    def walk(self, root: str | bytes | int = EXT4_ROOT_INO, *, max_depth: Optional[int] = None,
             on_error: str = "collect", errors: Optional[list[Issue]] = None) -> Iterator[WalkEntry]:
        """Depth-first recursive listing using live entries; yields WalkEntry.

        max_depth counts entries below root (children are depth 1).  Directory
        cycles via hard-linked directories are not descended twice along one
        ancestor chain and are reported.  on_error='collect' puts problems into
        ``errors`` (pass a list to receive them) and continues; 'raise' fails.
        Missing/zero directory blocks are reported as issues, not silently
        treated as empty directories.
        """
        if on_error not in ("collect", "raise"):
            raise ValueError("on_error must be 'collect' or 'raise'")
        if max_depth is not None and (not isinstance(max_depth, int) or max_depth < 0):
            raise ValueError("max_depth must be None or a non-negative int")
        if isinstance(root, (str, bytes)):
            root_ino = self.resolve(root)
            display_root = self._path_to_str(root)
            if display_root == "":
                display_root = "."
        elif isinstance(root, int) and not isinstance(root, bool):
            root_ino = root
            display_root = "/" if root_ino == EXT4_ROOT_INO else "/#%d" % root_ino
        else:
            raise TypeError("root must be a path or inode number")
        root_inode = self.get_inode(root_ino)
        if not root_inode.is_dir:
            raise Ext4NotADirectoryError("walk root inode %d is %s, not a directory"
                                         % (root_ino, root_inode.file_type))

        def report(issue: Issue) -> None:
            if on_error == "raise":
                if issue.kind == "missing_block":
                    raise MissingBlockError(issue.block, issue.detail)
                if issue.kind == "zero_block":
                    raise ZeroBlockError(issue.block, issue.detail)
                raise CorruptMetadataError(issue.detail)
            if errors is not None:
                errors.append(issue)

        # (dir ino, display path, depth, ancestors)
        stack: list[tuple[int, str, int, frozenset[int]]] = [
            (root_ino, display_root, 0, frozenset((root_ino,)))
        ]
        while stack:
            dir_ino, dir_path, depth, ancestors = stack.pop()
            if max_depth is not None and depth >= max_depth:
                continue
            listing = self.read_dir(dir_ino, strict=(on_error == "raise"))
            for issue in listing.issues:
                report(replace(issue, path=dir_path, inode=dir_ino))
            child_dirs: list[tuple[int, str, int, frozenset[int]]] = []
            for ent in listing.entries:
                if ent.name in (".", ".."):
                    continue
                child_depth = depth + 1
                if dir_path.endswith("/"):
                    child_path = dir_path + ent.name
                else:
                    child_path = dir_path + "/" + ent.name
                try:
                    child_inode = self.get_inode(ent.inode)
                except Ext4Error as exc:
                    issue = replace(self._issue_from_error(exc, inode=dir_ino, path=dir_path),
                                    detail="directory entry %r (inode %d): %s"
                                           % (ent.name, ent.inode, exc))
                    report(issue)
                    yield WalkEntry(path=child_path, parent_ino=dir_ino, name=ent.name,
                                    raw_name=ent.raw_name, ino=ent.inode, file_type=ent.file_type,
                                    depth=child_depth, inode=None, error=str(exc))
                    continue
                yield WalkEntry(path=child_path, parent_ino=dir_ino, name=ent.name,
                                raw_name=ent.raw_name, ino=ent.inode, file_type=ent.file_type,
                                depth=child_depth, inode=child_inode)
                if child_inode.is_dir:
                    if ent.inode in ancestors:
                        report(Issue("directory_cycle",
                                     "directory inode %d already an ancestor; not descending again"
                                     % ent.inode, inode=ent.inode, path=child_path))
                    elif max_depth is None or child_depth < max_depth:
                        child_dirs.append((ent.inode, child_path, child_depth,
                                           ancestors | frozenset((ent.inode,))))
            # Preserve readdir order while using an explicit stack.
            stack.extend(reversed(child_dirs))

    # -- journal detection (no recovery/replay) --------------------------------
    def journal_info(self) -> JournalInfo:
        """Detect the internal JBD2 journal and parse its superblock header.

        Detection only; this module never replays a journal.  A filesystem that
        needs recovery may be inconsistent.
        """
        sb = self.sb
        if not sb.has_journal:
            return JournalInfo(False, reason="HAS_JOURNAL feature not set")
        if sb.journal_dev:
            return JournalInfo(True, external_device=sb.journal_dev,
                               reason="external journal device; not read")
        if sb.journal_inum == 0:
            return JournalInfo(False, reason="s_journal_inum is 0")
        inode = self.get_inode(sb.journal_inum)
        raw = self.read_file_range(inode, 0, 1024)
        if len(raw) < 1024:
            raise CorruptMetadataError("journal inode %d is shorter than 1024 bytes"
                                       % sb.journal_inum)
        magic, block_type, sequence = struct.unpack_from(">III", raw, 0)
        if magic != JBD2_MAGIC:
            return JournalInfo(True, inode=sb.journal_inum, magic=magic, block_type=block_type,
                               reason="JBD2 magic mismatch (got 0x%08x)" % magic)
        if block_type == JBD2_SUPERBLOCK_V1:
            return JournalInfo(True, inode=sb.journal_inum, magic=magic, block_type=block_type,
                               reason="JBD2 v1 superblock detected; header fields not decoded")
        if block_type != JBD2_SUPERBLOCK_V2:
            return JournalInfo(True, inode=sb.journal_inum, magic=magic, block_type=block_type,
                               reason="not a JBD2 superblock (block_type=%d)" % block_type)
        (magic, block_type, sequence, j_bs, maxlen, first, seq, start, errno,
         f_compat, f_incompat, f_ro) = struct.unpack_from(">12I", raw, 0)
        return JournalInfo(True, inode=sb.journal_inum, magic=magic, block_type=block_type,
                           journal_block_size=j_bs, sequence=sequence, maxlen=maxlen,
                           first=first, start=start, errno=errno, feature_compat=f_compat,
                           feature_incompat=f_incompat, feature_ro_compat=f_ro,
                           reason="JBD2 v2 superblock detected; replay not implemented")

    # -- convenience -----------------------------------------------------------
    def describe(self) -> str:
        return str(self.sb) + " compat=%s incompat=%s ro_compat=%s" % (
            self.sb.compat_names, self.sb.feature_names, self.sb.ro_compat_names)


def open_ext4(callback: Callable[[int], Optional[bytes]], **kwargs: Any) -> Ext4FS:
    """Alias for Ext4FS(callback, **kwargs). See Ext4FS docstring."""
    return Ext4FS(callback, **kwargs)


def read_ext4(callback: Callable[[int], Optional[bytes]], **kwargs: Any) -> Ext4FS:
    """Alias for Ext4FS(callback, **kwargs). See Ext4FS docstring."""
    return Ext4FS(callback, **kwargs)


class FileReader(io.RawIOBase):
    """Seekable read-only file object (POSIX-like .read/.seek/.tell).

    Missing physical blocks always raise MissingBlockError; sparse holes and
    unwritten extents read as zeros.  Seeking past EOF is allowed; reads then
    return b''.  May be wrapped with io.BufferedReader if desired.
    """

    def __init__(self, fs: Ext4FS, inode: Inode):
        super().__init__()
        self._fs = fs
        self.inode = inode
        self._pos = 0
        self.name = "ext4:inode-%d" % inode.ino

    @property
    def size(self) -> int:
        return self.inode.size

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        self._checkClosed()
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._checkClosed()
        if whence == io.SEEK_SET:
            new = offset
        elif whence == io.SEEK_CUR:
            new = self._pos + offset
        elif whence == io.SEEK_END:
            new = self.size + offset
        else:
            raise ValueError("invalid whence (%r)" % (whence,))
        if new < 0:
            raise ValueError("negative seek position %d" % new)
        self._pos = new
        return new

    def read(self, size: Optional[int] = -1) -> bytes:
        self._checkClosed()
        if size is None or size < 0:
            size = max(0, self.size - self._pos)
        if not isinstance(size, int):
            raise TypeError("size must be int or None")
        if size == 0 or self._pos >= self.size:
            return b""
        length = min(size, self.size - self._pos)
        data = self._fs.read_file_range(self.inode, self._pos, length)
        self._pos += len(data)
        return data

    def readinto(self, b: Any) -> int:
        self._checkClosed()
        view = memoryview(b).cast("B")
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)

    def readall(self) -> bytes:
        return self.read()
