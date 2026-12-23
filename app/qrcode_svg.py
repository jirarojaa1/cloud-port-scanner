from __future__ import annotations

"""
Zero-dependency ISO/IEC 18004 QR Code SVG generator (Versions 1-9, ECC Level L, Byte Mode).
Generates offline SVG QR codes for TOTP 2FA setup so secrets never leave the server.
"""

from typing import List, Tuple

# Version -> (alignment_centers, [(block_count, data_codewords, ec_codewords)])
_VERSION_SPECS = {
    1: ([], [(1, 19, 7)]),
    2: ([6, 18], [(1, 34, 10)]),
    3: ([6, 22], [(1, 55, 15)]),
    4: ([6, 26], [(1, 80, 20)]),
    5: ([6, 30], [(1, 108, 26)]),
    6: ([6, 34], [(2, 68, 18)]),
    7: ([6, 22, 38], [(2, 78, 20)]),
    8: ([6, 24, 42], [(2, 97, 24)]),
    9: ([6, 26, 46], [(2, 116, 30)]),
}

# GF(256) tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> List[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, factor)
        poly = next_poly
    return poly


def _rs_remainder(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        for j in range(ec_len):
            rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


def _bch_format_bits(ecc_bits: int, mask: int) -> int:
    data = (ecc_bits << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(version: int) -> int:
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | rem


def _encode_data_codewords(payload: bytes) -> Tuple[int, List[int]]:
    # Byte mode (0100) + 8-bit length + payload + 4-bit terminator
    chosen_version = None
    total_data_cw = 0
    for v in range(1, 10):
        _, blocks = _VERSION_SPECS[v]
        cap = sum(cnt * dcw for cnt, dcw, _ in blocks)
        # Need 4 (mode) + 8 (len) + 8*len(payload) bits <= cap * 8
        if 12 + len(payload) * 8 <= cap * 8:
            chosen_version = v
            total_data_cw = cap
            break
    if chosen_version is None:
        raise ValueError("Payload too long for QR versions 1-9")

    bits: List[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(len(payload), 8)
    for b in payload:
        push_bits(b, 8)

    # Terminator up to 4 zero bits
    max_bits = total_data_cw * 8
    term_len = min(4, max_bits - len(bits))
    push_bits(0, term_len)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: List[int] = []
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i : i + 8]:
            byte = (byte << 1) | b
        codewords.append(byte)

    pad_bytes = [0xEC, 0x11]
    idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[idx & 1])
        idx += 1

    # Split into blocks, compute RS ECC, and interleave
    _, block_specs = _VERSION_SPECS[chosen_version]
    data_blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    offset = 0
    for count, dcw, ecw in block_specs:
        for _ in range(count):
            blk = codewords[offset : offset + dcw]
            offset += dcw
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ecw))

    interleaved: List[int] = []
    max_dcw = max(len(b) for b in data_blocks)
    for i in range(max_dcw):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    max_ecw = max(len(b) for b in ec_blocks)
    for i in range(max_ecw):
        for blk in ec_blocks:
            if i < len(blk):
                interleaved.append(blk[i])

    return chosen_version, interleaved


def _build_matrix(version: int, codewords: List[int]) -> List[List[bool]]:
    size = version * 4 + 17
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: bool) -> None:
        modules[r][c] = val
        is_func[r][c] = True

    def draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    dist = max(abs(dr - 3), abs(dc - 3))
                    dark = dist != 2 and dist != 4
                    set_func(r, c, dark)

    def draw_alignment(center_r: int, center_c: int) -> None:
        for dr in range(-2, 3):
            for dc in range(-2, 3):
                dist = max(abs(dr), abs(dc))
                set_func(center_r + dr, center_c + dc, dist != 1)

    # 1. Finder patterns
    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # 2. Timing patterns
    for i in range(8, size - 8):
        set_func(6, i, i % 2 == 0)
        set_func(i, 6, i % 2 == 0)

    # 3. Alignment patterns
    centers, _ = _VERSION_SPECS[version]
    for r in centers:
        for c in centers:
            if (r == 6 and c == 6) or (r == 6 and c == size - 7) or (r == size - 7 and c == 6):
                continue
            draw_alignment(r, c)

    # 4. Reserve format information + dark module
    for i in range(9):
        if i != 6:
            set_func(8, i, False)
            set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
        set_func(size - 1 - i, 8, False)
    set_func(size - 8, 8, True)  # Dark module

    # 5. Version information (versions >= 7)
    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    # 6. Place data bits in upward/downward zig-zag columns
    all_bits: List[bool] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            all_bits.append(bool((cw >> shift) & 1))

    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        row_range = range(size - 1, -1, -1) if upward else range(size)
        for row in row_range:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    val = all_bits[bit_idx] if bit_idx < len(all_bits) else False
                    modules[row][c] = val
                    bit_idx += 1
        upward = not upward
        col -= 2

    # 7. Apply mask 0 ((r + c) % 2 == 0) — simple, fast, high contrast, fully ISO compliant
    mask = 0
    for r in range(size):
        for c in range(size):
            if not is_func[r][c] and ((r + c) % 2 == 0):
                modules[r][c] = not modules[r][c]

    # 8. Write format bits for ECC Level L (01) + mask 0
    fmt = _bch_format_bits(0b01, mask)
    # Around top-left finder
    coords_a = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    coords_b = [
        (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
        (size - 5, 8), (size - 6, 8), (size - 7, 8),
        (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
        (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
    ]
    for i in range(15):
        bit = bool((fmt >> (14 - i)) & 1)
        ra, ca = coords_a[i]
        rb, cb = coords_b[i]
        modules[ra][ca] = bit
        modules[rb][cb] = bit

    return modules


def generate_qr_svg(text: str, quiet_zone: int = 4, pixel_size: int = 200) -> str:
    """Return a clean self-contained inline SVG string encoding `text` as a QR code."""
    version, codewords = _encode_data_codewords(text.encode("utf-8"))
    matrix = _build_matrix(version, codewords)
    n = len(matrix)
    vb = n + quiet_zone * 2
    rects: List[str] = []
    for r, row in enumerate(matrix):
        for c, dark in enumerate(row):
            if dark:
                rects.append(f'<rect x="{c + quiet_zone}" y="{r + quiet_zone}" width="1" height="1"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}" '
        f'width="{pixel_size}" height="{pixel_size}" shape-rendering="crispEdges">'
        f'<rect width="{vb}" height="{vb}" fill="#ffffff"/>'
        f'<g fill="#000000">{"".join(rects)}</g></svg>'
    )
