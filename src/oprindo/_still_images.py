"""Bounded header checks and exact writable C2PA spans for WebP and AVIF still images.

Only inspect declared fields. A plausible UUID or chunk name in pixels, XMP
or a thumbnail must not become a writable span. The native SDK validates the
manifest itself. All offsets below are absolute except inside AV1 bitstreams.
"""
from __future__ import annotations

from typing import NamedTuple

EXTENDED_TYPES = ("image/webp", "image/avif")
MAX_STILL_BYTES = 50 * 1024 * 1024
_C2PA = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
_STORE = bytes.fromhex("6332706100110010800000aa00389b71")


def _check(ok: object) -> None:
    if not ok:
        raise ValueError("invalid or unsupported still image")


def _size(width: int, height: int) -> tuple[int, int]:
    _check(0 < width <= 12000 and 0 < height <= 12000 and width * height <= 50_000_000)
    return width, height


class _Box(NamedTuple):
    kind: bytes
    start: int
    end: int


def _box(b: bytes, at: int, end: int) -> _Box:
    _check(at + 8 <= end)
    length = int.from_bytes(b[at:at + 4], "big")
    kind, start = b[at + 4:at + 8], at + 8
    if length == 1:
        _check(at + 16 <= end)
        length = int.from_bytes(b[start:start + 8], "big")
        start += 8
    elif length == 0 and kind == b"mdat" and end == len(b):
        length = end - at
    _check(start <= at + length <= end)
    return _Box(kind, start, at + length)


def _store(b: bytes, at: int, end: int, padded: bool = False) -> tuple[int, int]:
    root = _box(b, at, end)
    _check(root.kind == b"jumb")
    desc = _box(b, root.start, root.end)
    _check(desc.kind == b"jumd" and desc.start + 17 <= desc.end)
    _check(b[desc.start:desc.start + 16] == _STORE)
    if root.end != end:
        _check(padded and b.count(b"\0", root.end, end) == end - root.end)
    return at, root.end


def _webp(b: bytes) -> tuple[int, int] | None:
    def little(at: int, n: int) -> int:
        return int.from_bytes(b[at:at + n], "little")

    _check(b[:4] == b"RIFF" and b[8:12] == b"WEBP" and little(4, 4) == len(b) - 8)
    at, canvas, size, alpha, store = 12, None, None, False, None
    for _ in range(1024):
        if at == len(b):
            break
        _check(at + 8 <= len(b))
        kind, n, p = b[at:at + 4], little(at + 4, 4), at + 8
        end = p + n
        following = end + (n & 1)
        _check(following <= len(b) and (following == end or not b[end]))
        if kind == b"VP8X":
            _check(at == 12 and n == 10 and not b[p] & 2)
            canvas = _size(little(p + 4, 3) + 1, little(p + 7, 3) + 1)
        elif kind == b"ALPH":
            _check(canvas and not alpha and not size and n >= 2)
            method = b[p] & 3
            _check(method == 1 or (method == 0 and n == 1 + canvas[0] * canvas[1]))
            alpha = True
        elif kind == b"VP8 ":
            _check(not size and n > 10 and b[p] & 0x19 == 0x10)
            _check(b[p + 3:p + 6] == b"\x9d\x01\x2a" and little(p, 3) >> 5 < n - 10)
            size = _size(little(p + 6, 2) & 0x3FFF, little(p + 8, 2) & 0x3FFF)
        elif kind == b"VP8L":
            _check(not size and not alpha and n > 5 and b[p] == 0x2F)
            value = little(p + 1, 4)
            _check(not value >> 29)
            size = _size(1 + (value & 0x3FFF), 1 + ((value >> 14) & 0x3FFF))
        elif kind == b"C2PA":
            _check(following == len(b))
            store = _store(b, p, end)
        else:
            _check(at != 12 and kind not in (b"ANIM", b"ANMF"))
        at = following
    _check(at == len(b) and size and (canvas is None or size == canvas))
    return store


def _boxes(b: bytes, at: int, end: int) -> list[_Box]:
    out = []
    while at < end:
        _check(len(out) < 256)
        item = _box(b, at, end)
        out.append(item)
        at = item.end
    _check(at == end)
    return out


def _only(boxes: list[_Box], kind: bytes) -> _Box:
    [item] = [x for x in boxes if x.kind == kind]
    return item


class _Cursor:
    """Read integers of variable width, bounded by one box or item extent."""
    def __init__(self, b: bytes, box: _Box):
        self.b, self.at, self.end = b, box.start, box.end

    def read(self, n: int) -> int:
        _check(self.at + n <= self.end)
        self.at += n
        return int.from_bytes(self.b[self.at - n:self.at], "big")

    def version(self, maximum: int) -> int:
        version = self.read(1)
        _check(version <= maximum and self.read(3) == 0)
        return version


def _coded(b: bytes, children: list[_Box], media: list[_Box]) -> dict[int, _Box]:
    # Limit each local image item to one contiguous mdat extent.
    r = _Cursor(b, _only(children, b"iloc"))
    version = r.version(2)
    sizes = r.read(2)
    offset, length, base = sizes >> 12, (sizes >> 8) & 15, (sizes >> 4) & 15
    _check(not sizes & 15 and {offset, length, base} <= {0, 4, 8})
    width = 4 if version == 2 else 2
    count = r.read(width)
    _check(0 < count <= 16)
    items = {}
    for _ in range(count):
        item = r.read(width)
        _check(item and item not in items and (not version or not r.read(2)) and not r.read(2))
        origin = r.read(base)
        _check(r.read(2) == 1)
        start = origin + r.read(offset)
        end = start + r.read(length)
        _check(any(m.start <= start < end <= m.end for m in media))
        items[item] = _Box(b"item", start, end)
    _check(r.at == r.end)
    r = _Cursor(b, _only(children, b"iinf"))
    _check(r.read(4 if r.version(1) else 2) == count)
    entries = _boxes(b, r.at, r.end)
    _check(len(entries) == count)
    coded = {}
    for entry in entries:
        r = _Cursor(b, entry)
        v = r.read(1)
        _check(entry.kind == b"infe" and v in (2, 3) and r.read(3) <= 1)
        item = r.read(2 if v == 2 else 4)
        _check(item in items and not r.read(2) and r.at + 5 <= r.end)
        span = items.pop(item)
        kind = b[r.at:r.at + 4]
        if kind == b"av01":
            coded[item] = span
        else:
            _check(kind in (b"Exif", b"mime"))
    r = _Cursor(b, _only(children, b"pitm"))
    _check(len(coded) <= 2 and r.read(4 if r.version(1) else 2) in coded and r.at == r.end)
    return coded


def _sequence(b: bytes, at: int, end: int) -> tuple[int, int]:
    # Dimension prefix of reduced still or untimed single-operating-point AV1.
    bit = at * 8

    def bits(n: int) -> int:
        nonlocal bit
        _check(bit + n <= end * 8)
        value = 0
        for _ in range(n):
            value = value * 2 + ((b[bit // 8] >> (7 - bit % 8)) & 1)
            bit += 1
        return value

    _check(bits(3) <= 2)
    still = bits(1)
    if bits(1):
        _check(still)
        bits(5)
    else:
        _check(not bits(7))
        bits(12)
        if bits(5) > 7:
            bits(1)
    width, height = bits(4) + 1, bits(4) + 1
    return _size(bits(width) + 1, bits(height) + 1)


def _frame(b: bytes, span: _Box, size: tuple[int, int]) -> None:
    r = _Cursor(b, span)
    sequence = frame = split = False
    for _ in range(256):
        if r.at == r.end:
            break
        header = r.read(1)
        _check(header & 0x83 == 2)
        if header & 4:
            r.read(1)
        length = 0
        for i in range(8):
            byte = r.read(1)
            length |= (byte & 127) << (7 * i)
            if not byte & 128:
                break
        _check(not byte & 128 and r.at + length <= r.end)
        kind = (header >> 3) & 15
        if kind == 1:
            _check(not sequence and _sequence(b, r.at, r.at + length) == size)
            sequence = True
        elif kind in (3, 6):
            _check(sequence and not frame and not split and length)
            split, frame = kind == 3, kind == 6
        elif kind == 4:
            _check(split and length)
            frame = True
        else:
            _check(kind in (2, 5, 15))
        r.at += length
    _check(frame and r.at == r.end)


def _properties(b: bytes, iprp: _Box, coded: dict[int, _Box]) -> None:
    children = _boxes(b, iprp.start, iprp.end)
    ipco = _only(children, b"ipco")
    props = _boxes(b, ipco.start, ipco.end)
    size = None
    for p in props:
        if p.kind == b"ispe":
            r = _Cursor(b, p)
            _check(not r.read(4))
            dims = _size(r.read(4), r.read(4))
            _check(r.at == r.end and (not size or dims == size))
            size = dims
        elif p.kind == b"av1C":
            _check(p.end - p.start == 4 and b[p.start] == 0x81)
    _check(size)
    r = _Cursor(b, _only(children, b"ipma"))
    v, flags, count = r.read(1), r.read(3), r.read(4)
    _check(v <= 1 and flags <= 1 and count <= 16)
    seen = set()
    for _ in range(count):
        item = r.read(4 if v else 2)
        _check(item not in seen)
        seen.add(item)
        kinds = []
        for _ in range(r.read(1)):
            index = r.read(2) & 0x7FFF if flags else r.read(1) & 127
            _check(index <= len(props))
            if index:
                kinds.append(props[index - 1].kind)
        if item in coded:
            _check(kinds.count(b"ispe") == kinds.count(b"av1C") == 1)
            _frame(b, coded[item], size)
    _check(r.at == r.end and coded.keys() <= seen)


def _avif(b: bytes) -> tuple[int, int] | None:
    top = _boxes(b, 0, len(b))
    ftyp = _only(top, b"ftyp")
    n = ftyp.end - ftyp.start
    _check(top[0] == ftyp and 12 <= n <= 256 and not n % 4)
    brands = {b[i:i + 4] for i in range(ftyp.start, ftyp.end, 4) if i != ftyp.start + 4}
    _check(b"avif" in brands and not brands & {b"avis", b"msf1"})
    media = [box for box in top if box.kind == b"mdat"]
    _check(media and not any(x.kind in (b"moov", b"moof") for x in top))
    r = _Cursor(b, _only(top, b"meta"))
    r.version(0)
    children = _boxes(b, r.at, r.end)
    handler = _only(children, b"hdlr")
    _check(handler.start + 24 <= handler.end and b[handler.start + 8:handler.start + 12] == b"pict")
    _properties(b, _only(children, b"iprp"), _coded(b, children, media))

    store = None
    for kind, p, end in top:
        if kind != b"uuid":
            continue
        _check(p + 16 <= end)
        if b[p:p + 16] != _C2PA:
            continue
        _check(not store and p < media[0].start and p + 37 <= end)
        # FullBox v0, manifest purpose, no auxiliary Merkle boxes.
        _check(b[p + 16:p + 37] == bytes(4) + b"manifest\0" + bytes(8))
        store = _store(b, p + 37, end, padded=True)
    return store


def inspect_still(asset: bytes, mime_type: str) -> tuple[int, int] | None:
    """Return an embedded store span or None. Malformed assets raise ValueError."""
    _check(mime_type in EXTENDED_TYPES and len(asset) <= MAX_STILL_BYTES)
    return _webp(asset) if mime_type == "image/webp" else _avif(asset)
