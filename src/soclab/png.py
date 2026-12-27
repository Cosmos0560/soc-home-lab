"""PNG screenshots (PLAN.md D18): keep the picture, drop everything else.

A PNG file is a signature and a list of chunks. Text, time and EXIF chunks can name a program, a
person or a machine, so only the chunks that a viewer needs for the picture are kept. The pixels are
not looked at: that is the owner's crop and the visual review (a stated residual risk)."""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterator

SIGNATURE = b"\x89PNG\r\n\x1a\n"
KEPT = frozenset({b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs"})
MAX_PNG_BYTES = 400 * 1024


class PngError(ValueError):
    """Not a PNG file that can be read safely; the message holds nothing from the file."""


def _chunks(data: bytes) -> Iterator[tuple[bytes, bytes]]:
    """(type, the whole chunk) up to and including IEND."""
    if not data.startswith(SIGNATURE):
        raise PngError("not a PNG file")
    position = len(SIGNATURE)
    while True:
        head = data[position : position + 8]
        if len(head) < 8:
            raise PngError("the PNG file is cut off")
        length, kind = struct.unpack(">I4s", head)
        end = position + 12 + length
        if end > len(data):
            raise PngError("the PNG file is cut off")
        (crc,) = struct.unpack(">I", data[end - 4 : end])
        if crc != zlib.crc32(data[position + 4 : end - 4]):
            raise PngError("a PNG chunk has a wrong checksum")
        yield kind, data[position:end]
        if kind == b"IEND":
            return
        position = end


def strip(data: bytes) -> tuple[bytes, int]:
    """The file with the kept chunks only, and the number of parts that were dropped. Bytes after
    the last chunk count as one part."""
    kept: list[bytes] = []
    kinds: list[bytes] = []
    dropped = size = 0
    for kind, chunk in _chunks(data):
        size += len(chunk)
        if kind in KEPT:
            kept.append(chunk)
            kinds.append(kind)
        elif kind[:1].isupper():
            raise PngError("a PNG chunk that the picture needs is of an unknown type")
        else:
            dropped += 1
    if kinds[0] != b"IHDR" or b"IDAT" not in kinds:
        raise PngError("the PNG file has no picture")
    if len(data) > len(SIGNATURE) + size:
        dropped += 1
    return SIGNATURE + b"".join(kept), dropped


def problem(data: bytes) -> str | None:
    """Why a committed file may not stay as it is, or None."""
    try:
        _, dropped = strip(data)
    except PngError as error:
        return str(error)
    if dropped:
        return "holds PNG chunks or bytes that the sanitizer drops"
    if len(data) > MAX_PNG_BYTES:
        return "larger than 400 KiB"
    return None
