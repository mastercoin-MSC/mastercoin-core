"""Pure-stdlib ISO/IEC 18004 QR Code SVG generator (Byte mode, Versions 1-8, EC Level M).

Zero external packages, zero network calls, zero third-party QR APIs.
Generates real, scannable QR SVGs offline for BIP-21 funding URIs and private addresses.
"""

from __future__ import annotations

from typing import List, Tuple

# (total_codewords, ec_codewords_per_block, num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2, alignment_centers)
VERSION_TABLE = {
    1: (26, 10, 1, 16, 0, 0, []),
    2: (44, 16, 1, 28, 0, 0, [6, 18]),
    3: (70, 26, 1, 44, 0, 0, [6, 22]),
    4: (100, 18, 2, 32, 0, 0, [6, 26]),
    5: (134, 24, 2, 43, 0, 0, [6, 30]),
    6: (172, 16, 4, 27, 0, 0, [6, 34]),
    7: (196, 18, 4, 31, 0, 0, [6, 22, 38]),
    8: (242, 22, 2, 38, 2, 39, [6, 24, 42]),
}

# GF(256) primitive polynomial 0x11d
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
        root = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, root)
        poly = next_poly
    return poly


def _rs_remainder(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_generator(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        factor = rem[i]
        if factor != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], factor)
    return rem[len(data):]


def _select_version(byte_len: int) -> int:
    for ver in range(1, 9):
        _, _, b1, d1, b2, d2, _ = VERSION_TABLE[ver]
        total_data_cw = b1 * d1 + b2 * d2
        # Mode (4 bits) + char count (8 bits for v1..v9) + data + terminator
        if total_data_cw * 8 >= 4 + 8 + byte_len * 8:
            return ver
    raise ValueError(f"payload too long for QR v1-v8 ({byte_len} bytes; max 152 bytes)")


def _encode_codewords(payload: bytes, version: int) -> List[int]:
    _, ec_per_block, b1, d1, b2, d2, _ = VERSION_TABLE[version]
    total_data_cw = b1 * d1 + b2 * d2
    bits: List[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(len(payload), 8)
    for byte in payload:
        push_bits(byte, 8)
    term = min(4, total_data_cw * 8 - len(bits))
    push_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw = [0] * (len(bits) // 8)
    for idx in range(len(data_cw)):
        val = 0
        for b in range(8):
            val = (val << 1) | bits[idx * 8 + b]
        data_cw[idx] = val

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[pad_idx % 2])
        pad_idx += 1

    # Split into blocks and interleave data + EC codewords
    data_blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    offset = 0
    for _ in range(b1):
        blk = data_cw[offset:offset + d1]
        offset += d1
        data_blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_per_block))
    for _ in range(b2):
        blk = data_cw[offset:offset + d2]
        offset += d2
        data_blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_per_block))

    out: List[int] = []
    max_data = max(len(b) for b in data_blocks)
    for i in range(max_data):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_per_block):
        for blk in ec_blocks:
            out.append(blk[i])
    return out


def _format_bits(mask: int) -> int:
    # EC level M = 00
    data = (0b00 << 3) | mask
    rem = data << 10
    poly = 0x537
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= poly << i
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    rem = version << 12
    poly = 0x1F25
    for i in range(5, -1, -1):
        if rem & (1 << (i + 12)):
            rem ^= poly << i
    return (version << 12) | rem


def build_qr_matrix(text: str) -> List[List[bool]]:
    payload = text.encode("utf-8")
    ver = _select_version(len(payload))
    size = 17 + 4 * ver
    codewords = _encode_codewords(payload, ver)
    align_centers = VERSION_TABLE[ver][6]

    matrix: List[List[bool]] = [[False] * size for _ in range(size)]
    is_func: List[List[bool]] = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            matrix[r][c] = val
            is_func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, in_outer and (on_border or in_center))

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        set_func(6, i, i % 2 == 0)
        set_func(i, 6, i % 2 == 0)

    # Alignment patterns
    for r0 in align_centers:
        for c0 in align_centers:
            if (r0 == 6 and c0 == 6) or (r0 == 6 and c0 == size - 7) or (r0 == size - 7 and c0 == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = max(abs(dr), abs(dc)) != 1
                    set_func(r0 + dr, c0 + dc, val)

    # Dark module & reserve format info
    set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
        is_func[size - 1 - i][8] = True

    # Version info for v >= 7
    if ver >= 7:
        vbits = _version_bits(ver)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    # Place data bits in upward/downward 2-col zig-zag
    data_bits: List[bool] = []
    for cw in codewords:
        for s in range(7, -1, -1):
            data_bits.append(bool((cw >> s) & 1))

    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    val = data_bits[bit_idx] if bit_idx < len(data_bits) else False
                    matrix[r][c] = val
                    bit_idx += 1
        upward = not upward
        col -= 2

    # Apply mask 0 ((r + c) % 2 == 0) & write format bits
    mask = 0
    for r in range(size):
        for c in range(size):
            if not is_func[r][c] and (r + c) % 2 == 0:
                matrix[r][c] = not matrix[r][c]

    fbits = _format_bits(mask)
    for i in range(6):
        matrix[8][i] = bool((fbits >> i) & 1)
    matrix[8][7] = bool((fbits >> 6) & 1)
    matrix[8][8] = bool((fbits >> 7) & 1)
    matrix[7][8] = bool((fbits >> 8) & 1)
    for i in range(9, 15):
        matrix[14 - i][8] = bool((fbits >> i) & 1)
    for i in range(8):
        matrix[size - 1 - i][8] = bool((fbits >> i) & 1)
    for i in range(8, 15):
        matrix[8][size - 15 + i] = bool((fbits >> i) & 1)

    return matrix


def render_qr_svg(text: str, module_px: int = 5, border: int = 4) -> str:
    matrix = build_qr_matrix(text)
    n = len(matrix)
    dim = (n + 2 * border) * module_px
    rects: List[str] = []
    for r, row in enumerate(matrix):
        for c, dark in enumerate(row):
            if dark:
                x = (c + border) * module_px
                y = (r + border) * module_px
                rects.append(f'<rect x="{x}" y="{y}" width="{module_px}" height="{module_px}"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="{dim}" height="{dim}" role="img" aria-label="QR Code">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<g fill="#080c12">{"".join(rects)}</g></svg>'
    )
