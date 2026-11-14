"""Microsoft Cabinet (MS-CAB) member extraction: a vendor format, not an RFC.

Read from three Microsoft documents, retrieved 2026-11-14 (ROADMAP row `m7.document`):

- "Microsoft Cabinet Format", learn.microsoft.com/en-us/previous-versions/bb417343(v=msdn.10),
  ms.date 2013-11-19 (text (c) 1997). Its chapters "Cabinet File Format" (CFHEADER, CFFOLDER,
  CFFILE, CFDATA, the Checksum Method, the UTF Encoding Method, a sample cabinet) and "Microsoft
  MSZIP Data Compression Format" are what this module implements. Cited below as [CAB] and [MSZIP].
- "[MS-MCI]: Microsoft ZIP (MSZIP) Compression and Decompression Data Structure", section
  "Structures", learn.microsoft.com, last updated 2019-02-14: an MSZIP block is the signature
  0x43 0x4B and RFC 1951 blocks, the last marked final, the history kept between blocks, at most
  32 KB uncompressed and 32 KB + 12 compressed. Cited as [MS-MCI].
- "FCIAddFile function (fci.h)", learn.microsoft.com: the `typeCompress` values tcompTYPE_NONE
  0x0000 and tcompTYPE_MSZIP 0x0001. [CAB] says the valid CFFOLDER.typeCompress values "are
  defined in each compression format's specification" and [MSZIP] gives none, so reading the API's
  TCOMP values as the on-disk ones is this module's reading; the sample cabinet in [CAB] (0, none)
  and both pinned Microsoft CTL cabinets (1, MSZIP) agree with it.

Only what a single, self-contained cabinet needs is read. A cabinet that is part of a set (the
cfhdrPREV_CABINET or cfhdrNEXT_CABINET flag, a continued folder, a CFDATA block with cbUncomp 0),
LZX or Quantum compression, and a name whose bytes are locale-dependent are `UnsupportedCabinet`:
this module does not decide, rather than guessing. Every structural fault is `MalformedCabinet`. No
other exception escapes for any input bytes, which `tests/test_cab.py` checks by mutation.

The consumer is `pkix.ctl`; `trustatlas` reads `authroot.stl` out of `authrootstl.cab` through
`member()`. See "Why the CTL rows belong here" in ROADMAP.md.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from .errors import MalformedCabinet, UnsupportedCabinet

__all__ = [
    "MAX_MEMBER_SIZE",
    "Member",
    "checksum",
    "member",
    "members",
]

# pkix's bound, not the document's: the largest member it will inflate. authroot.stl was 204,675
# octets on 2026-11-07; a cabinet that claims more than this is refused before any inflation.
MAX_MEMBER_SIZE = 16 * 1024 * 1024

_SIGNATURE = b"MSCF"  # [CAB] CFHEADER.signature
_HEADER = struct.Struct("<4sIIIIIBBHHHHH")  # [CAB] CFHEADER up to and including iCabinet
_FOLDER = struct.Struct("<IHH")  # [CAB] CFFOLDER without abReserve
_FILE = struct.Struct("<IIHHHH")  # [CAB] CFFILE without szName
_DATA = struct.Struct("<IHH")  # [CAB] CFDATA without abReserve and ab

_PREV_CABINET = 0x0001  # [CAB] cfhdrPREV_CABINET
_NEXT_CABINET = 0x0002  # [CAB] cfhdrNEXT_CABINET
_RESERVE_PRESENT = 0x0004  # [CAB] cfhdrRESERVE_PRESENT
_KNOWN_FLAGS = _PREV_CABINET | _NEXT_CABINET | _RESERVE_PRESENT
_MAX_HEADER_RESERVE = 60_000  # [CAB] "Values for cbCFHeader range from 0 to 60,000"

_CONTINUED = (0xFFFD, 0xFFFE, 0xFFFF)  # [CAB] ifoldCONTINUED_FROM_PREV, _TO_NEXT, _PREV_AND_NEXT
_NAME_IS_UTF = 0x80  # [CAB] _A_NAME_IS_UTF

_TCOMP_NONE = 0x0000  # FCIAddFile: tcompTYPE_NONE
_TCOMP_MSZIP = 0x0001  # FCIAddFile: tcompTYPE_MSZIP
_COMPRESSION = {_TCOMP_NONE: "none", _TCOMP_MSZIP: "mszip"}

_MSZIP_SIGNATURE = b"CK"  # [MS-MCI] 0x43 0x4B
_MSZIP_BLOCK = 32 * 1024  # [MS-MCI] "no more than 32 KB of uncompressed data"
_MSZIP_MAX_COMPRESSED = _MSZIP_BLOCK + 12  # [MS-MCI] "32 KB + 12 bytes"


@dataclass(frozen=True)
class Member:
    """One file of a cabinet, inflated, with the record that described it.

    `compression` is the folder's method ("none" or "mszip"), because a caller deciding whether
    to trust these bytes needs to know whether they were inflated. `date`, `time` and `attribs`
    are the raw CFFILE fields: [CAB] calls the date and time "typically" local last-modified time
    but "application-defined", so they are not turned into a datetime here.
    """

    name: str
    raw_name: bytes
    data: bytes
    compression: str
    folder: int
    date: int
    time: int
    attribs: int


@dataclass(frozen=True)
class _Folder:
    start: int
    blocks: int
    compression: str


@dataclass(frozen=True)
class _File:
    size: int
    offset: int
    folder: int
    date: int
    time: int
    attribs: int
    raw_name: bytes
    name: str


@dataclass(frozen=True)
class _Cabinet:
    data: bytes
    data_reserve: int
    folders: tuple[_Folder, ...]
    files: tuple[_File, ...]


def checksum(data: bytes, seed: int = 0) -> int:
    """[CAB] "Checksum Method": CSUMCompute over `data`, starting from `seed`.

    Whole 4-octet groups are read little-endian and XORed in. The 1 to 3 octets left over are
    packed the way the document's switch statement packs them, first octet highest, which is not
    little-endian: for three octets a, b, c the word is (a << 16) | (b << 8) | c.
    """
    csum = seed
    whole = len(data) - len(data) % 4
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        csum ^= word
    tail = 0
    for octet in data[whole:]:
        tail = (tail << 8) | octet
    return (csum ^ tail) & 0xFFFFFFFF


def _decode_name(raw: bytes, attribs: int) -> str:
    """[CAB] CFFILE.szName and "UTF Encoding Method"."""
    if attribs & _NAME_IS_UTF:
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedCabinet(
                "CFFILE.szName has _A_NAME_IS_UTF set but is not UTF encoded"
            ) from exc
        # The document's UTF stops at three octets, characters 0x0000 to 0xFFFF.
        if any(ord(ch) > 0xFFFF for ch in name):
            raise MalformedCabinet("CFFILE.szName encodes a character above 0xFFFF")
        return name
    if any(octet > 0x7F for octet in raw):
        raise UnsupportedCabinet(
            "CFFILE.szName has octets above 0x7F without _A_NAME_IS_UTF; [CAB] leaves them "
            "to the current locale, so the name cannot be read without guessing one"
        )
    return raw.decode("ascii")


def _read_cstring(cab: bytes, at: int, field: str, limit: int | None) -> tuple[bytes, int]:
    end = cab.find(b"\x00", at)
    if end < 0:
        raise MalformedCabinet(f"{field} is not NUL-terminated before the end of the cabinet")
    if limit is not None and end - at > limit:
        raise MalformedCabinet(f"{field} is longer than {limit} octets")
    return cab[at:end], end + 1


def _parse(cab: bytes) -> _Cabinet:
    if not isinstance(cab, bytes | bytearray | memoryview):
        raise TypeError("a cabinet is bytes")
    cab = bytes(cab)
    if len(cab) < 4 or cab[:4] != _SIGNATURE:
        raise MalformedCabinet("not a cabinet: CFHEADER.signature is not 'MSCF'")
    if len(cab) < _HEADER.size:
        raise MalformedCabinet(f"truncated: {len(cab)} octets, CFHEADER alone needs {_HEADER.size}")
    (
        _sig,
        _reserved1,
        cb_cabinet,
        _reserved2,
        coff_files,
        _reserved3,
        version_minor,
        version_major,
        c_folders,
        c_files,
        flags,
        _set_id,
        _i_cabinet,
    ) = _HEADER.unpack_from(cab)
    if cb_cabinet != len(cab):
        raise MalformedCabinet(
            f"CFHEADER.cbCabinet says {cb_cabinet} octets and the input has {len(cab)}"
        )
    if version_major != 1:
        raise UnsupportedCabinet(
            f"cabinet format version {version_major}.{version_minor}; [CAB] describes 1.3"
        )
    if flags & ~_KNOWN_FLAGS:
        raise MalformedCabinet(f"CFHEADER.flags sets reserved bits: {flags:#06x}")
    if flags & (_PREV_CABINET | _NEXT_CABINET):
        raise UnsupportedCabinet("this cabinet is one of a set; only a single cabinet is read")

    at = _HEADER.size
    header_reserve = folder_reserve = data_reserve = 0
    if flags & _RESERVE_PRESENT:
        # [CAB] prints that cbCFData is absent when the flag "is set"; the structure and the two
        # sibling fields say all three are present exactly when it is set, which is read here.
        if at + 4 > len(cab):
            raise MalformedCabinet("truncated in the CFHEADER reserve sizes")
        header_reserve, folder_reserve, data_reserve = struct.unpack_from("<HBB", cab, at)
        at += 4
        if header_reserve > _MAX_HEADER_RESERVE:
            raise MalformedCabinet(f"CFHEADER.cbCFHeader is {header_reserve}, above 60,000")
        at += header_reserve
        if at > len(cab):
            raise MalformedCabinet("truncated in CFHEADER.abReserve")

    if c_folders == 0 and c_files:
        raise MalformedCabinet("files but no CFFOLDER entries")
    folders = []
    for index in range(c_folders):
        if at + _FOLDER.size + folder_reserve > len(cab):
            raise MalformedCabinet(f"truncated in CFFOLDER {index}")
        start, blocks, type_compress = _FOLDER.unpack_from(cab, at)
        at += _FOLDER.size + folder_reserve
        if type_compress not in _COMPRESSION:
            raise UnsupportedCabinet(
                f"CFFOLDER {index} typeCompress {type_compress:#06x}: only none (0) and MSZIP (1)"
            )
        if start >= len(cab):
            raise MalformedCabinet(f"CFFOLDER {index}.coffCabStart is past the end")
        folders.append(_Folder(start, blocks, _COMPRESSION[type_compress]))

    if coff_files > len(cab):
        raise MalformedCabinet("CFHEADER.coffFiles is past the end")
    at = coff_files
    files = []
    for index in range(c_files):
        if at + _FILE.size > len(cab):
            raise MalformedCabinet(f"truncated in CFFILE {index}")
        size, offset, folder, date, time, attribs = _FILE.unpack_from(cab, at)
        raw_name, at = _read_cstring(cab, at + _FILE.size, f"CFFILE {index}.szName", None)
        if not raw_name:
            raise MalformedCabinet(f"CFFILE {index} has an empty name")
        if folder in _CONTINUED:
            raise UnsupportedCabinet(f"CFFILE {index} continues across cabinets")
        if folder >= c_folders:
            raise MalformedCabinet(f"CFFILE {index}.iFolder {folder} with {c_folders} folders")
        name = _decode_name(raw_name, attribs)
        files.append(_File(size, offset, folder, date, time, attribs, raw_name, name))
    return _Cabinet(cab, data_reserve, tuple(folders), tuple(files))


def _inflate(cabinet: _Cabinet, index: int, need: int) -> bytes:
    """The first `need` uncompressed octets of folder `index`, every block on the way checked."""
    folder = cabinet.folders[index]
    cab = cabinet.data
    out = bytearray()
    at = folder.start
    for block in range(folder.blocks):
        if len(out) >= need:
            break
        where = f"CFFOLDER {index} CFDATA {block}"
        if at + _DATA.size + cabinet.data_reserve > len(cab):
            raise MalformedCabinet(f"truncated in {where} header")
        csum, cb_data, cb_uncomp = _DATA.unpack_from(cab, at)
        body = at + _DATA.size + cabinet.data_reserve
        if body + cb_data > len(cab):
            raise MalformedCabinet(f"{where}.cbData runs past the end of the cabinet")
        payload = cab[body : body + cb_data]
        if cb_uncomp == 0:
            raise UnsupportedCabinet(f"{where} continues into the next cabinet")
        if csum:
            if cabinet.data_reserve:
                # [CAB] says the checksum runs "from CFDATA.cbData through CFDATA.ab[cbData-1]",
                # which would cover abReserve, and its code covers ab and then the four octets of
                # cbData and cbUncomp, which would not. Both readings agree only without a reserve.
                raise UnsupportedCabinet(
                    f"{where} has a checksum and a per-datablock reserve; [CAB] gives two readings"
                )
            expected = checksum(cab[at + 4 : at + 8], checksum(payload))
            if expected != csum:
                raise MalformedCabinet(f"{where}.csum is {csum:#010x}, computed {expected:#010x}")
        if folder.compression == "none":
            if cb_data != cb_uncomp:
                raise MalformedCabinet(f"{where} is stored but cbData != cbUncomp")
            out += payload
        else:
            out += _mszip_block(payload, cb_uncomp, bytes(out[-_MSZIP_BLOCK:]), where)
        at = body + cb_data
    if len(out) < need:
        raise MalformedCabinet(
            f"CFFOLDER {index} holds {len(out)} uncompressed octets, a file needs {need}"
        )
    return bytes(out)


def _mszip_block(payload: bytes, size: int, history: bytes, where: str) -> bytes:
    """[MS-MCI] one MSZIP block: 'CK', then RFC 1951 blocks ending with a final one."""
    if size > _MSZIP_BLOCK:
        raise MalformedCabinet(f"{where} claims {size} uncompressed octets, MSZIP allows 32 KB")
    if len(payload) > _MSZIP_MAX_COMPRESSED:
        raise MalformedCabinet(f"{where} has {len(payload)} compressed octets, above 32 KB + 12")
    if payload[:2] != _MSZIP_SIGNATURE:
        raise MalformedCabinet(f"{where} does not start with the MSZIP signature 'CK'")
    # The history buffer survives from block to block ([MS-MCI], [MSZIP]); a raw deflate stream
    # (RFC 1951, no zlib wrapper) primed with it as a preset dictionary is exactly that.
    try:
        inflater = (
            zlib.decompressobj(wbits=-15, zdict=history) if history else zlib.decompressobj(-15)
        )
        data = inflater.decompress(payload[2:], size + 1)
    except zlib.error as exc:
        raise MalformedCabinet(f"{where} is not a valid deflate stream: {exc}") from exc
    if len(data) != size:
        raise MalformedCabinet(f"{where} inflates to more or less than cbUncomp {size}")
    if not inflater.eof:
        raise MalformedCabinet(f"{where} does not end with a final RFC 1951 block")
    if inflater.unused_data:
        raise MalformedCabinet(f"{where} has octets after its final RFC 1951 block")
    return data


def _extract(cabinet: _Cabinet, entry: _File, limit: int) -> Member:
    if entry.size > limit:
        raise MalformedCabinet(
            f"{entry.name!r} claims {entry.size} octets, above the limit of {limit}"
        )
    end = entry.offset + entry.size
    folder = _inflate(cabinet, entry.folder, end)
    return Member(
        name=entry.name,
        raw_name=entry.raw_name,
        data=folder[entry.offset : end],
        compression=cabinet.folders[entry.folder].compression,
        folder=entry.folder,
        date=entry.date,
        time=entry.time,
        attribs=entry.attribs,
    )


def members(cab: bytes, *, limit: int = MAX_MEMBER_SIZE) -> tuple[Member, ...]:
    """Every member of a single MS-CAB cabinet, in CFFILE order, inflated and checked.

    Read per the "Microsoft Cabinet Format" document ([CAB]: CFHEADER, CFFOLDER, CFFILE, CFDATA and
    its Checksum Method) and [MS-MCI] for MSZIP; see the module docstring for the editions.
    `limit` bounds each member's claimed size before anything is inflated.

    Raises `MalformedCabinet` for bytes that break the format and `UnsupportedCabinet` for a
    cabinet set, a continued folder, LZX or Quantum, or a locale-dependent name.
    """
    cabinet = _parse(cab)
    return tuple(_extract(cabinet, entry, limit) for entry in cabinet.files)


def member(cab: bytes, name: str, *, limit: int = MAX_MEMBER_SIZE) -> Member:
    """The member called `name` of a single MS-CAB cabinet, inflated and checked.

    Read per the "Microsoft Cabinet Format" document ([CAB]) and [MS-MCI]; see `members()` and the
    module docstring. Only the folder holding `name` is inflated, and only as far as its end.

    Raises `KeyError` when no CFFILE carries the name, `MalformedCabinet` when two do (which one a
    reader returns would be a choice the format does not make), and otherwise what `members()`
    raises.
    """
    cabinet = _parse(cab)
    found = [entry for entry in cabinet.files if entry.name == name]
    if not found:
        raise KeyError(name)
    if len(found) > 1:
        raise MalformedCabinet(f"{len(found)} CFFILE entries are named {name!r}")
    return _extract(cabinet, found[0], limit)
