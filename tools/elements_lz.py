# -*- coding: utf-8 -*-
"""LZ-декодер клиента PW (0x1402b0090) и оболочка блоков (0x1402b0f00)."""

def _peek32(data, bitpos):
    """32 бита от bitpos, MSB-first; за концом данных - нули."""
    val = 0
    for k in range(32):
        bp = bitpos + k
        byte = bp >> 3
        if byte < len(data):
            val = (val << 1) | ((data[byte] >> (7 - (bp & 7))) & 1)
        else:
            val <<= 1
    return val

def lz_decompress(src, maxout):
    out = bytearray()
    consumed = 0
    total_bits = len(src) * 8
    while total_bits > consumed + 7:
        eax = _peek32(src, consumed)
        if eax < 0x80000000:
            out.append(eax >> 24); consumed += 8
            continue
        if eax < 0xC0000000:
            out.append(((eax >> 23) & 0x7f) | 0x80); consumed += 9
            continue
        if eax < 0xE0000000:
            # префикс 110: расстояние 0x140+
            dist = ((eax >> 16) & 0x1fff) + 0x140
            ea = (eax << 16) & 0xffffffff
            if ea < 0x80000000: length = 3; consumed += 17
            elif ea < 0xC0000000: length = ((ea & 0x30000000) | 0x40000000) >> 28; consumed += 20
            elif ea < 0xE0000000: length = ((ea & 0x1C000000) | 0x20000000) >> 26; consumed += 22
            elif ea < 0xF0000000: length = ((ea & 0x0F000000) | 0x10000000) >> 24; consumed += 24
            else:
                consumed += 16
                e = _peek32(src, consumed)
                if e < 0xF8000000: length = ((e & 0x07C00000) | 0x08000000) >> 22; consumed += 26
                elif e < 0xFC000000: length = ((e & 0x03F00000) | 0x04000000) >> 20; consumed += 28
                elif e < 0xFE000000: length = ((e & 0x01FC0000) | 0x02000000) >> 18; consumed += 30
                elif e < 0xFF000000: length = ((e & 0x00FF0000) | 0x01000000) >> 16; consumed += 32
                elif e < 0xFF800000: length = ((e & 0x007FC000) | 0x00800000) >> 14; consumed += 34
                elif e < 0xFFC00000: length = ((e & 0x003FF000) | 0x00400000) >> 12; consumed += 36
                elif e < 0xFFE00000: length = ((e & 0x001FFC00) | 0x00200000) >> 10; consumed += 38
                elif e < 0xFFF00000: length = ((e & 0x000FFF00) | 0x00100000) >> 8; consumed += 40
                else: return None, "bad length code (shift 16)"
        elif eax < 0xF0000000:
            # префикс 1110: расстояние 0x40+
            dist = ((eax >> 20) & 0xff) + 0x40
            ea = (eax << 12) & 0xffffffff
            if ea < 0x80000000: length = 3; consumed += 13
            elif ea < 0xC0000000: length = ((ea & 0x30000000) | 0x40000000) >> 28; consumed += 16
            elif ea < 0xE0000000: length = ((ea & 0x1C000000) | 0x20000000) >> 26; consumed += 18
            elif ea < 0xF0000000: length = ((ea & 0x0F000000) | 0x10000000) >> 24; consumed += 20
            elif ea < 0xF8000000: length = ((ea & 0x07C00000) | 0x08000000) >> 22; consumed += 22
            elif ea < 0xFC000000: length = ((ea & 0x03F00000) | 0x04000000) >> 20; consumed += 24
            else:
                consumed += 12
                e = _peek32(src, consumed)
                if e < 0xFE000000: length = ((e & 0x01FC0000) | 0x02000000) >> 18; consumed += 26
                elif e < 0xFF000000: length = ((e & 0x00FF0000) | 0x01000000) >> 16; consumed += 28
                elif e < 0xFF800000: length = ((e & 0x007FC000) | 0x00800000) >> 14; consumed += 30
                elif e < 0xFFC00000: length = ((e & 0x003FF000) | 0x00400000) >> 12; consumed += 32
                elif e < 0xFFE00000: length = ((e & 0x001FFC00) | 0x00200000) >> 10; consumed += 34
                elif e < 0xFFF00000: length = ((e & 0x000FFF00) | 0x00100000) >> 8; consumed += 36
                else: return None, "bad length code (shift 12)"
        else:
            # префикс 1111: расстояние 1..63
            dist = (eax >> 22) & 0x3f
            ea = (eax << 10) & 0xffffffff
            if ea < 0x80000000: length = 3; consumed += 11
            elif ea < 0xC0000000: length = ((ea & 0x30000000) | 0x40000000) >> 28; consumed += 14
            elif ea < 0xE0000000: length = ((ea & 0x1C000000) | 0x20000000) >> 26; consumed += 16
            elif ea < 0xF0000000: length = ((ea & 0x0F000000) | 0x10000000) >> 24; consumed += 18
            elif ea < 0xF8000000: length = ((ea & 0x07C00000) | 0x08000000) >> 22; consumed += 20
            elif ea < 0xFC000000: length = ((ea & 0x03F00000) | 0x04000000) >> 20; consumed += 22
            elif ea < 0xFE000000: length = ((ea & 0x01FC0000) | 0x02000000) >> 18; consumed += 24
            else:
                consumed += 10
                e = _peek32(src, consumed)
                if e < 0xFF000000: length = ((e & 0x00FF0000) | 0x01000000) >> 16; consumed += 26
                elif e < 0xFF800000: length = ((e & 0x007FC000) | 0x00800000) >> 14; consumed += 28
                elif e < 0xFFC00000: length = ((e & 0x003FF000) | 0x00400000) >> 12; consumed += 30
                elif e < 0xFFE00000: length = ((e & 0x001FFC00) | 0x00200000) >> 10; consumed += 32
                elif e < 0xFFF00000: length = ((e & 0x000FFF00) | 0x00100000) >> 8; consumed += 34
                else: return None, "bad length code (shift 10)"
        if dist == 0 or dist > len(out):
            return None, f"bad distance {dist} at out {len(out)}"
        if len(out) + length > maxout:
            return None, "output over maxout"
        for _ in range(length):
            out.append(out[-dist])
    return bytes(out), None

def block_decompress(src, maxout):
    out = bytearray(); pos = 0
    while pos + 2 <= len(src) and len(out) < maxout:
        h = int.from_bytes(src[pos:pos+2], "little"); pos += 2
        blen = h & 0x7fff
        if blen == 0: break
        if pos + blen > len(src): return None, f"block overflow at {pos}"
        if h & 0x8000:
            chunk, err = lz_decompress(src[pos:pos+blen], maxout - len(out))
            if err: return None, err
            out += chunk
        else:
            out += src[pos:pos+blen]
        pos += blen
    return bytes(out), None
