"""PNG screenshots (PLAN.md D18): only the picture is kept, and a damaged or foreign file is
refused. The files are built here, byte by byte."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

import pytest
import yaml

from soclab.evidence import evidence_findings
from soclab.png import MAX_PNG_BYTES, SIGNATURE, PngError, problem, strip
from soclab.sanitize import MANIFEST_PATH


def chunk(kind: bytes, body: bytes = b"") -> bytes:
    data = kind + body
    return struct.pack(">I", len(body)) + data + struct.pack(">I", zlib.crc32(data))


HEAD = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
PICTURE = chunk(b"IDAT", zlib.compress(b"\0\0"))
END = chunk(b"IEND")
CLEAN = SIGNATURE + HEAD + chunk(b"pHYs", bytes(9)) + PICTURE + END


def test_a_clean_file_stays_as_it_is() -> None:
    assert strip(CLEAN) == (CLEAN, 0)
    assert problem(CLEAN) is None


@pytest.mark.parametrize("kind", [b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME", b"iCCP"])
def test_chunks_that_are_not_the_picture_are_dropped(kind: bytes) -> None:
    dirty = CLEAN.replace(PICTURE, chunk(kind, b"private words") + PICTURE)
    assert strip(dirty) == (CLEAN, 1)
    assert problem(dirty) == "holds PNG chunks or bytes that the sanitizer drops"


def test_bytes_after_the_end_are_dropped() -> None:
    assert strip(CLEAN + b"private words") == (CLEAN, 1)
    assert problem(CLEAN + b"x") is not None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"\xff\xd8\xff\xe0 a JPEG file", "not a PNG file"),
        (SIGNATURE, "the PNG file is cut off"),
        (CLEAN[:-1], "the PNG file is cut off"),
        (CLEAN.replace(PICTURE, PICTURE[:-1] + b"\0"), "a PNG chunk has a wrong checksum"),
        (SIGNATURE + HEAD + END, "the PNG file has no picture"),
        (SIGNATURE + PICTURE + HEAD + END, "the PNG file has no picture"),
        (
            SIGNATURE + HEAD + chunk(b"XXXX") + PICTURE + END,
            "a PNG chunk that the picture needs is of an unknown type",
        ),
    ],
)
def test_other_files_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(PngError) as error:
        strip(data)
    assert str(error.value) == message
    assert problem(data) == message


def test_a_large_file_is_found() -> None:
    large = SIGNATURE + HEAD + chunk(b"IDAT", bytes(MAX_PNG_BYTES)) + END
    assert problem(large) == "larger than 400 KiB"


@pytest.mark.parametrize(
    ("name", "data", "message"),
    [
        ("01-alert.png", CLEAN, None),
        ("01-alert.png", b"x", "not a PNG file"),
        ("lsass.dmp", b"x", "not a file type that the sanitizer writes"),
    ],
)
def test_the_evidence_check_reads_screenshots(
    tmp_path: Path, name: str, data: bytes, message: str | None
) -> None:
    path = f"evidence/t1003-001-sample/wazuh/{name}"
    (tmp_path / path).parent.mkdir(parents=True)
    (tmp_path / path).write_bytes(data)
    listed = {path: {"sha256": hashlib.sha256(data).hexdigest()}}
    (tmp_path / MANIFEST_PATH).write_text(
        yaml.safe_dump({"schema": 1, "files": listed}), encoding="utf-8"
    )
    found = [item.message for item in evidence_findings(tmp_path, [path, MANIFEST_PATH])]
    assert found == ([] if message is None else [message])
