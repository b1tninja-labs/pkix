"""`pkix.cab`: MS-CAB member extraction (ROADMAP rows `m7.document` and `cab.member()`).

Evidence, from the most independent to the least:

* the pinned Microsoft CTL cabinets (cached outside the tree by `tools/fetch_ctl.py`; the test
  skips, loudly, without them), whose members must come out byte for byte as Windows'
  `expand.exe` wrote them on 2026-11-14;
* a cabinet written by Windows' own `makecab.exe`, on a machine that has it;
* the sample cabinet printed in "Microsoft Cabinet Format" ("A Sample Cabinet File"), including its
  CFDATA checksum, which pins the Checksum Method;
* cabinets built here from the document's field tables, for multi-block MSZIP with history, several
  folders and every refusal.

`MalformedCabinet` and `UnsupportedCabinet` are the only exceptions any byte string may produce
(`KeyError` for a name that is not there), which the mutation test checks.
"""

from __future__ import annotations

import contextlib
import hashlib
import random
import shutil
import struct
import subprocess
import zlib

import pytest

from pkix import cab
from pkix.errors import MalformedCabinet, PkixError, UnsupportedCabinet
from tools import fetch_ctl

# "Microsoft Cabinet Format", section "A Sample Cabinet File": two small text files, stored.
SAMPLE = bytes.fromhex(
    "4D 53 43 46 00 00 00 00 FD 00 00 00 00 00 00 00"
    "2C 00 00 00 00 00 00 00 03 01 01 00 02 00 00 00"
    "22 06 00 00 5E 00 00 00 01 00 00 00 4D 00 00 00"
    "00 00 00 00 00 00 6C 22 BA 59 20 00 68 65 6C 6C"
    "6F 2E 63 00 4A 00 00 00 4D 00 00 00 00 00 6C 22"
    "E7 59 20 00 77 65 6C 63 6F 6D 65 2E 63 00 BD 5A"
    "A6 30 97 00 97 00 23 69 6E 63 6C 75 64 65 20 3C"
    "73 74 64 69 6F 2E 68 3E 0D 0A 0D 0A 76 6F 69 64"
    "20 6D 61 69 6E 28 76 6F 69 64 29 0D 0A 7B 0D 0A"
    "20 20 20 20 70 72 69 6E 74 66 28 22 48 65 6C 6C"
    "6F 2C 20 77 6F 72 6C 64 21 5C 6E 22 29 3B 0D 0A"
    "7D 0D 0A 23 69 6E 63 6C 75 64 65 20 3C 73 74 64"
    "69 6F 2E 68 3E 0D 0A 0D 0A 76 6F 69 64 20 6D 61"
    "69 6E 28 76 6F 69 64 29 0D 0A 7B 0D 0A 20 20 20"
    "20 70 72 69 6E 74 66 28 22 57 65 6C 63 6F 6D 65"
    "21 5C 6E 22 29 3B 0D 0A 7D 0D 0A 0D 0A"
)

# What Windows' expand.exe wrote for the pinned cabinets on 2026-11-14 (size, sha256).
EXPANDED = {
    "authrootstl.cab": (
        "authroot.stl",
        204_675,
        "2f402c0556aaa1dc3afa2750a88bfd1670a72619ad4a34de2d340db677742f40",
    ),
    "disallowedcertstl.cab": (
        "disallowedcert.stl",
        6_704,
        "5ea4f4d3bdbff49d51e0795f8ea2a5f7508e08d863ebc2486cc2f10e896663d1",
    ),
}


def build(
    folders: list[list[tuple[str, bytes]]],
    *,
    compression: int = 1,
    block: int = 32 * 1024,
    with_checksum: bool = True,
    flags: int = 0,
    attribs: int = 0x20,
) -> bytes:
    """A single cabinet laid out exactly as the document's field tables describe it."""
    header_size = 36
    folder_records = len(folders) * 8
    file_records = b""
    data_areas: list[bytes] = []
    counts: list[int] = []
    for index, files in enumerate(folders):
        offset = 0
        stream = b""
        for name, data in files:
            raw = name.encode("utf-8") + b"\x00"
            file_records += struct.pack(
                "<IIHHHH", len(data), offset, index, 0x226C, 0x59BA, attribs
            )
            file_records += raw
            offset += len(data)
            stream += data
        blocks = b""
        count = 0
        history = b""
        chunks = [stream[i : i + block] for i in range(0, len(stream), block)] or [b""]
        for chunk in chunks:
            if compression == 1:
                packer = (
                    zlib.compressobj(9, zlib.DEFLATED, -15, zdict=history)
                    if history
                    else zlib.compressobj(9, zlib.DEFLATED, -15)
                )
                payload = b"CK" + packer.compress(chunk) + packer.flush()
                history = (history + chunk)[-32 * 1024 :]
            else:
                payload = chunk
            sizes = struct.pack("<HH", len(payload), len(chunk))
            csum = cab.checksum(sizes, cab.checksum(payload)) if with_checksum else 0
            blocks += struct.pack("<I", csum) + sizes + payload
            count += 1
        data_areas.append(blocks)
        counts.append(count)
    coff_files = header_size + folder_records
    start = coff_files + len(file_records)
    folder_bytes = b""
    for area, count in zip(data_areas, counts, strict=True):
        folder_bytes += struct.pack("<IHH", start, count, compression)
        start += len(area)
    total = start
    n_files = sum(len(files) for files in folders)
    header = b"MSCF" + struct.pack(
        "<IIIIIBBHHHHH", 0, total, 0, coff_files, 0, 3, 1, len(folders), n_files, flags, 0x0622, 0
    )
    return header + folder_bytes + file_records + b"".join(data_areas)


def patched(data: bytes, offset: int, fmt: str, value: int) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, value)
    return bytes(out)


LONG = b"".join(b"line %06d of a text that repeats itself\r\n" % i for i in range(4000))


# --- the document's own sample ----------------------------------------------------------------


def test_the_sample_cabinet_of_the_document_reads_as_its_two_files():
    hello, welcome = cab.members(SAMPLE)
    assert (hello.name, len(hello.data), hello.folder) == ("hello.c", 77, 0)
    assert (welcome.name, len(welcome.data), welcome.folder) == ("welcome.c", 74, 0)
    assert hello.data.startswith(b"#include <stdio.h>")
    assert b'printf("Hello, world!\\n");' in hello.data
    assert b'printf("Welcome!\\n");' in welcome.data
    # The document decodes these as March 12, 1997, 11:13:52 and _A_ARCHIVE; they stay raw here.
    assert (hello.date, hello.time, hello.attribs) == (0x226C, 0x59BA, 0x20)
    assert hello.compression == "none"
    assert cab.member(SAMPLE, "welcome.c") == welcome


def test_the_checksum_method_reproduces_the_csum_of_the_sample():
    """CSUMCompute over ab[] and then cbData and cbUncomp gives the sample's 0x30A65ABD; 151
    octets leave a remainder of three, so the document's packing of the tail octets is pinned too."""
    payload = SAMPLE[0x66:]
    assert len(payload) == 0x97
    assert cab.checksum(SAMPLE[0x62:0x66], cab.checksum(payload)) == 0x30A65ABD
    assert cab.checksum(b"\x01\x02\x03") == 0x010203
    assert cab.checksum(b"\x01\x00\x00\x00\x01\x02") == 0x00000102 ^ 0x00000001


# --- independent writers and the real fixtures ------------------------------------------------


@pytest.mark.parametrize("name", sorted(EXPANDED))
def test_the_pinned_microsoft_ctl_cabinets_yield_what_expand_exe_wrote(name):
    path = fetch_ctl.path_of(name)
    problem = fetch_ctl.verify(path, name)
    if problem is not None:
        pytest.skip(
            f"pinned CTL cabinet absent ({problem}): run `python tools/fetch_ctl.py`; nothing "
            "about Microsoft's own cabinets was checked"
        )
    stl, size, sha256 = EXPANDED[name]
    found = cab.members(path.read_bytes())
    assert [m.name for m in found] == [stl]
    (only,) = found
    assert only.compression == "mszip"
    assert len(only.data) == size
    assert hashlib.sha256(only.data).hexdigest() == sha256
    assert cab.member(path.read_bytes(), stl) == only


@pytest.mark.skipif(shutil.which("makecab") is None, reason="makecab.exe is a Windows tool")
def test_a_cabinet_written_by_makecab_reads_back(tmp_path):
    source = tmp_path / "payload.txt"
    source.write_bytes(LONG)
    target = tmp_path / "out.cab"
    subprocess.run(  # noqa: S603 - fixed tool, paths of our own temporary directory
        ["makecab", "/D", "CompressionType=MSZIP", str(source), str(target)],  # noqa: S607
        check=True,
        capture_output=True,
    )
    (only,) = cab.members(target.read_bytes())
    assert only.name == "payload.txt"
    assert only.compression == "mszip"
    assert only.data == LONG
    assert len(LONG) > 4 * 32 * 1024  # several MSZIP blocks, so the history is exercised


def test_mszip_blocks_keep_the_history_and_folders_reset_it():
    first = LONG
    second = b"another folder, another history\n" * 3000
    data = build([[("a.txt", first[:1000]), ("b.txt", first[1000:])], [("c.txt", second)]])
    a, b, c = cab.members(data)
    assert a.data + b.data == first
    assert c.data == second
    assert (a.folder, b.folder, c.folder) == (0, 0, 1)
    assert cab.member(data, "c.txt").data == second


def test_a_utf_name_is_read_and_a_locale_name_is_not():
    data = build([[("café.txt", b"x")]], attribs=0x20 | 0x80)
    assert cab.member(data, "café.txt").raw_name == "café.txt".encode()
    locale = build([[("café.txt", b"x")]], attribs=0x20)
    with pytest.raises(UnsupportedCabinet, match="locale"):
        cab.members(locale)


# --- hostile input ----------------------------------------------------------------------------


@pytest.mark.parametrize("source", ["sample", "mszip"])
def test_every_truncation_is_refused_as_malformed(source):
    data = SAMPLE if source == "sample" else build([[("x", LONG[:70_000])]])
    for length in range(len(data)):
        with pytest.raises(MalformedCabinet):
            cab.members(data[:length])


def test_a_wrong_signature_is_refused():
    with pytest.raises(MalformedCabinet, match="MSCF"):
        cab.members(b"MSCE" + SAMPLE[4:])
    with pytest.raises(MalformedCabinet, match="MSCF"):
        cab.members(b"PK\x03\x04" + SAMPLE[4:])


def test_trailing_octets_disagree_with_cb_cabinet():
    with pytest.raises(MalformedCabinet, match="cbCabinet"):
        cab.members(SAMPLE + b"\x00")


def test_an_oversized_member_is_refused_before_anything_is_inflated():
    claim = patched(SAMPLE, 0x2C, "<I", 0xFFFFFFFF)
    with pytest.raises(MalformedCabinet, match="above the limit"):
        cab.members(claim)
    with pytest.raises(MalformedCabinet, match="above the limit"):
        cab.member(build([[("x", LONG)]]), "x", limit=1024)


def test_a_member_larger_than_its_folder_is_refused():
    with pytest.raises(MalformedCabinet, match="a file needs"):
        cab.members(patched(SAMPLE, 0x2C, "<I", 200))


def test_a_block_that_inflates_past_cb_uncomp_is_refused():
    data = build([[("x", b"A" * 30_000)]])
    folder_start = struct.unpack_from("<I", data, 36)[0]
    # Shrink cbUncomp and drop the checksum so only the size check stands between the bytes and
    # an over-long result.
    short = patched(patched(data, folder_start + 6, "<H", 100), folder_start, "<I", 0)
    short = patched(short, 0x2C, "<I", 100)
    with pytest.raises(MalformedCabinet, match="cbUncomp"):
        cab.members(short)


def test_an_mszip_block_without_its_signature_is_refused():
    data = build([[("x", b"hello" * 100)]], with_checksum=False)
    start = struct.unpack_from("<I", data, 36)[0]
    with pytest.raises(MalformedCabinet, match="'CK'"):
        cab.members(data[: start + 8] + b"ZZ" + data[start + 10 :])


def test_a_wrong_checksum_is_refused_and_a_zero_one_is_not_checked():
    bad = patched(SAMPLE, 0x5E, "<I", 0x30A65ABC)
    with pytest.raises(MalformedCabinet, match="csum"):
        cab.members(bad)
    assert cab.members(patched(SAMPLE, 0x5E, "<I", 0))[0].name == "hello.c"


def test_a_cfdata_block_running_past_the_end_is_refused():
    with pytest.raises(MalformedCabinet, match="past the end"):
        cab.members(patched(SAMPLE, 0x62, "<H", 0x98))


def test_a_file_in_a_folder_that_does_not_exist_is_refused():
    with pytest.raises(MalformedCabinet, match="iFolder"):
        cab.members(patched(SAMPLE, 0x34, "<H", 1))


def test_a_name_without_its_nul_is_refused():
    # The sample's header, folder and first CFFILE only, with the name's NUL overwritten: the name
    # runs to the end of the cabinet.
    data = bytearray(SAMPLE[:0x44])
    data[0x43] = ord("X")
    struct.pack_into("<I", data, 0x08, len(data))  # cbCabinet
    struct.pack_into("<H", data, 0x1C, 1)  # cFiles
    struct.pack_into("<I", data, 0x24, 0x2C)  # coffCabStart, inside the shortened cabinet
    with pytest.raises(MalformedCabinet, match="NUL"):
        cab.members(bytes(data))


def test_reserved_flag_bits_are_refused():
    with pytest.raises(MalformedCabinet, match="reserved bits"):
        cab.members(patched(SAMPLE, 0x1E, "<H", 0x0008))


@pytest.mark.parametrize(
    ("offset", "fmt", "value", "match"),
    [
        (0x1E, "<H", 0x0001, "set"),  # cfhdrPREV_CABINET
        (0x1E, "<H", 0x0002, "set"),  # cfhdrNEXT_CABINET
        (0x34, "<H", 0xFFFD, "continues"),  # ifoldCONTINUED_FROM_PREV
        (0x2A, "<H", 0x1503, "typeCompress"),  # LZX with a 21-bit window
        (0x2A, "<H", 0x0002, "typeCompress"),  # Quantum
        (0x19, "<B", 2, "version"),
    ],
)
def test_what_pkix_does_not_read_is_unsupported_rather_than_guessed(offset, fmt, value, match):
    with pytest.raises(UnsupportedCabinet, match=match):
        cab.members(patched(SAMPLE, offset, fmt, value))


def test_a_continued_cfdata_block_is_unsupported():
    with pytest.raises(UnsupportedCabinet, match="next cabinet"):
        cab.members(patched(patched(SAMPLE, 0x64, "<H", 0), 0x5E, "<I", 0))


def test_two_members_of_one_name_are_ambiguous_and_a_missing_name_is_a_key_error():
    data = build([[("same", b"one"), ("same", b"two")]])
    assert [m.data for m in cab.members(data)] == [b"one", b"two"]
    with pytest.raises(MalformedCabinet, match="named 'same'"):
        cab.member(data, "same")
    with pytest.raises(KeyError):
        cab.member(SAMPLE, "absent.c")


def test_a_reserve_area_is_skipped_and_a_reserved_cfdata_checksum_is_not_guessed():
    # cfhdrRESERVE_PRESENT with cbCFHeader 4, cbCFFolder 0, cbCFData 0: the sample with four
    # application octets after the header, every offset after them moved by eight.
    body = SAMPLE[0x24:]
    header = bytearray(SAMPLE[:0x24])
    struct.pack_into("<I", header, 0x08, len(SAMPLE) + 8)
    struct.pack_into("<I", header, 0x10, 0x2C + 8)
    struct.pack_into("<H", header, 0x1E, 0x0004)
    moved = bytearray(bytes(header) + struct.pack("<HBB", 4, 0, 0) + b"abcd" + body)
    struct.pack_into("<I", moved, 0x24 + 8, 0x5E + 8)
    hello, _welcome = cab.members(bytes(moved))
    assert hello.data.startswith(b"#include")

    struct.pack_into("<B", moved, 0x24 + 3, 2)  # cbCFData 2 with a checksummed block
    with pytest.raises((UnsupportedCabinet, MalformedCabinet)):
        cab.members(bytes(moved))


def test_no_mutation_of_a_cabinet_escapes_as_anything_but_a_pkix_error():
    rng = random.Random(20261114)
    seeds = [SAMPLE, build([[("a", LONG[:40_000]), ("b", LONG[40_000:80_000])]])]
    for seed in seeds:
        for _ in range(1500):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 4)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            with contextlib.suppress(PkixError):
                cab.members(bytes(data))
