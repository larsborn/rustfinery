"""
Writes ACE archives for the conformance vectors of xtace: stored members, members compressed
with the ACE 1.0 LZ77 method and with the ACE 2.0 blocked method (LZ77, EXE and DELTA modes,
and SOUND and PIC segments that are found by a seeded search over random bit streams), solid
archives, comments, and members encrypted with the Blowfish variant of ACE.

The encoder is written from the decoder in `refinery.lib.thirdparty.acefile`; it uses the
Huffman tree construction of that module to assign codes. The CRC of every member is the CRC of
what the reference decoder produces from the compressed stream, so the stream only has to be
decodable, not optimal. Used by `arc1_vectors.py`.
"""
from __future__ import annotations

import io
import random
import struct
import zlib

from refinery.lib.thirdparty import acefile
from refinery.lib.thirdparty.acefile import ACE, Huffman, LZ77, AceBlowfish

MAXW = LZ77.MAXCODEWIDTH
NUMMAIN = LZ77.NUMMAINCODES
NUMLEN = LZ77.NUMLENCODES
TYPECODE = LZ77.TYPECODE

FLAG_ADDSIZE = 1
FLAG_COMMENT = 2
FLAG_64BIT = 4
FLAG_V20 = 1 << 8
FLAG_SFX = 1 << 9
FLAG_NTSECURITY = 1 << 10
FLAG_MULTIVOLUME = 1 << 11
FLAG_ADVERT = 1 << 12
FLAG_CONTPREV = 1 << 12
FLAG_RECOVERY = 1 << 13
FLAG_CONTNEXT = 1 << 13
FLAG_LOCKED = 1 << 14
FLAG_PASSWORD = 1 << 14
FLAG_SOLID = 1 << 15

DOSDATE = (43 << 25) | (11 << 21) | (14 << 16) | (22 << 11) | (13 << 5) | 10


class BitWriter:
    def __init__(self):
        self.bits: list[int] = []

    def write(self, value: int, count: int):
        for k in range(count - 1, -1, -1):
            self.bits.append((value >> k) & 1)

    def getvalue(self, extra_words: int = 1) -> bytes:
        bits = list(self.bits)
        while len(bits) % 32:
            bits.append(0)
        bits.extend([0] * (32 * extra_words))
        out = bytearray()
        for k in range(0, len(bits), 32):
            word = 0
            for b in bits[k:k + 32]:
                word = word << 1 | b
            out += struct.pack('<I', word)
        return bytes(out)


def complete_lengths(symbols: list[int], limit: int) -> dict[int, int]:
    """
    Code lengths for the given symbols that form a complete prefix code: with n symbols and
    w = ceil(log2 n), 2^w - n symbols get w - 1 bits and the others w bits.
    """
    n = len(symbols)
    if n <= 1:
        return {s: 1 for s in symbols}
    w = (n - 1).bit_length()
    short = (1 << w) - n
    assert w <= limit
    return {s: (w - 1 if k < short else w) for k, s in enumerate(symbols)}


def huffman_lengths(freq: dict[int, int], limit: int) -> dict[int, int]:
    """
    Huffman code lengths for the frequencies, or complete uniform lengths if a code would be
    longer than the limit.
    """
    import heapq
    symbols = sorted(s for s, f in freq.items() if f > 0)
    if len(symbols) <= 1:
        return complete_lengths(symbols, limit)
    heap = [(freq[s], k, [s]) for k, s in enumerate(symbols)]
    heapq.heapify(heap)
    depth = {s: 0 for s in symbols}
    counter = len(heap)
    while len(heap) > 1:
        f1, _, a = heapq.heappop(heap)
        f2, _, b = heapq.heappop(heap)
        for s in a + b:
            depth[s] += 1
        heapq.heappush(heap, (f1 + f2, counter, a + b))
        counter += 1
    if max(depth.values()) > limit:
        return complete_lengths(symbols, limit)
    return depth


class Code:
    """
    The codes of a tree as the reference reconstructs it from the widths.
    """
    def __init__(self, widths: list[int], max_width: int):
        tree = Huffman._make_tree(list(widths), max_width)
        self.widths = tree.widths
        self.max_width = max_width
        self.first = {}
        for index, symbol in enumerate(tree.codes):
            self.first.setdefault(symbol, index)

    def put(self, bw: BitWriter, symbol: int):
        w = self.widths[symbol]
        bw.write(self.first[symbol] >> (self.max_width - w), w)


def write_tree(bw: BitWriter, lengths: dict[int, int], num_codes: int, rng: random.Random | None = None) -> Code:
    """
    Writes the widths of a tree in the format of `Huffman.read_tree` and returns its codes.
    """
    num_widths = max(lengths, default=0) + 1
    widths = [lengths.get(s, 0) for s in range(num_widths)]
    nonzero = [w for w in widths if w]
    lower = (min(nonzero) - 1) if nonzero and rng and rng.random() < 0.5 else 0
    stored = [(w - lower) if w else 0 for w in widths]
    upper = max(stored) + 1
    if upper > 15:
        lower = 0
        stored = list(widths)
        upper = max(stored) + 1
    diffs = []
    previous = 0
    for k, c in enumerate(stored):
        diffs.append(c if k == 0 else (c - previous) % upper)
        previous = c
    # zero differences in runs of four or more are written with the run symbol
    tokens = []
    k = 0
    while k < len(diffs):
        if diffs[k] == 0:
            j = k
            while j < len(diffs) and diffs[j] == 0 and j - k < 19:
                j += 1
            if j - k >= 4:
                tokens.append(('run', j - k))
                k = j
                continue
        tokens.append(('w', diffs[k]))
        k += 1
    used = sorted({t[1] if t[0] == 'w' else upper for t in tokens})
    wlengths = complete_lengths(used, Huffman.MAXWIDTHWIDTH)
    width_widths = [wlengths.get(s, 0) for s in range(upper + 1)]
    bw.write(num_widths - 1, 9)
    bw.write(lower, 4)
    bw.write(upper, 4)
    for w in width_widths:
        bw.write(w, 3)
    wcode = Code(width_widths, Huffman.MAXWIDTHWIDTH)
    for kind, value in tokens:
        if kind == 'w':
            wcode.put(bw, value)
        else:
            wcode.put(bw, upper)
            bw.write(value - 4, 4)
    return Code(widths, MAXW)


# ---------------------------------------------------------------------------------------------
# LZ77 symbols


def lz_tokens(data: bytes, history: bytes = b'', rng: random.Random | None = None, max_dist: int = 1 << 22,
              literal_only: bool = False) -> list[tuple]:
    """
    Greedy LZ77 parse of data, where matches may reach into the history.
    Tokens: ('lit', byte), ('copy', distance, length) with the distance of the reference
    (one less than the real distance).
    """
    buffer = history + data
    start = len(history)
    tokens = []
    table: dict[bytes, list[int]] = {}
    for p in range(max(0, start - 4096), start):
        table.setdefault(buffer[p:p + 3], []).append(p)
    p = start
    while p < len(buffer):
        best = (0, 0)
        if not literal_only and p + 3 <= len(buffer):
            for q in reversed(table.get(buffer[p:p + 3], [])[-16:]):
                dist = p - q
                if dist > max_dist:
                    continue
                n = 0
                while p + n < len(buffer) and buffer[q + n] == buffer[p + n] and n < 200:
                    n += 1
                if n > best[0]:
                    best = (n, dist)
        n, dist = best
        v = dist - 1
        need = 2 if v <= 255 else 3 if v <= 8191 else 4
        if n >= max(need, 3) and (rng is None or rng.random() > 0.05):
            tokens.append(('copy', v, n))
            for k in range(n):
                table.setdefault(buffer[p + k:p + k + 3], []).append(p + k)
            p += n
        else:
            tokens.append(('lit', buffer[p]))
            table.setdefault(buffer[p:p + 3], []).append(p)
            p += 1
    return tokens


class LzEncoder:
    """
    Encodes LZ77 tokens into the symbol blocks of `LZ77.SymbolReader`, with the distance
    history of the decoder. The symbol stream continues across calls, as in the decoder.
    """
    def __init__(self, bw: BitWriter, rng: random.Random, block_size: int = 32767):
        self.bw = bw
        self.rng = rng
        self.block_size = block_size
        self.hist = [0, 0, 0, 0]
        self.pending: list[tuple] = []

    def _symbols(self, tokens):
        out = []
        for token in tokens:
            if token[0] == 'lit':
                out.append((token[1], None))
            elif token[0] == 'copy':
                _, v, n = token
                if v in self.hist:
                    offset = 3 - self.hist.index(v)
                    base = 3 if offset > 1 else 2
                    if n - base >= 0 and n - base < NUMLEN:
                        self.hist.pop(3 - offset)
                        self.hist.append(v)
                        out.append((256 + offset, ('len', n - base)))
                        continue
                base = 2 if v <= 255 else 3 if v <= 8191 else 4
                length = n - base
                assert 0 <= length < NUMLEN
                bits = 0 if v == 0 else 1 if v == 1 else v.bit_length()
                self.hist.pop(0)
                self.hist.append(v)
                out.append((260 + bits, ('dist', v, bits, length)))
            elif token[0] == 'mode':
                out.append((TYPECODE, token))
        return out

    def add(self, tokens):
        self.pending.extend(self._symbols(tokens))

    def flush(self):
        symbols = self.pending
        self.pending = []
        k = 0
        while k < len(symbols):
            size = min(self.block_size, len(symbols) - k)
            block = symbols[k:k + size]
            k += size
            mfreq: dict[int, int] = {}
            lfreq: dict[int, int] = {}
            for s, extra in block:
                mfreq[s] = mfreq.get(s, 0) + 1
                if extra and extra[0] in ('len', 'dist'):
                    length = extra[1] if extra[0] == 'len' else extra[3]
                    lfreq[length] = lfreq.get(length, 0) + 1
            main = write_tree(self.bw, huffman_lengths(mfreq, MAXW), NUMMAIN, self.rng)
            lens = write_tree(self.bw, huffman_lengths(lfreq, MAXW), NUMLEN, self.rng)
            self.bw.write(size, 15)
            for s, extra in block:
                main.put(self.bw, s)
                if extra is None:
                    continue
                if extra[0] == 'len':
                    lens.put(self.bw, extra[1])
                elif extra[0] == 'dist':
                    _, v, bits, length = extra
                    if bits >= 2:
                        self.bw.write(v - (1 << (bits - 1)), bits - 1)
                    lens.put(self.bw, length)
                else:
                    _, mode, args = extra
                    self.bw.write(mode, 8)
                    if mode == ACE.MODE_LZ77_DELTA:
                        self.bw.write(args[0], 8)
                        self.bw.write(args[1], 17)
                    elif mode == ACE.MODE_LZ77_EXE:
                        self.bw.write(args[0], 8)


def mode_token(mode: int, *args: int):
    return ('mode', mode, args)


# ---------------------------------------------------------------------------------------------
# reference decoding, used for the CRC of a member


class Hang(Exception):
    pass


def reference_decode(engine: ACE, comptype: int, stream: bytes, size: int, dicsize: int) -> bytes | None:
    """
    What the reference decoder makes of the stream, or None if it fails; raises Hang where the
    reference would not terminate.
    """
    f = io.BytesIO(stream)
    if comptype == 0:
        gen = engine.decompress_stored(f, size, dicsize)
    elif comptype == 1:
        gen = engine.decompress_lz77(f, size, dicsize)
    else:
        gen = engine.decompress_blocked(f, size, dicsize)
    out = bytearray()
    empty = 0
    try:
        for chunk in gen:
            out += chunk
            empty = empty + 1 if not chunk else 0
            if empty > 1000:
                raise Hang
            if len(out) > 1 << 20:
                return None
    except Hang:
        raise
    except Exception:
        return None
    return bytes(out)


def ace_crc32(data: bytes) -> int:
    return zlib.crc32(data) ^ 0xFFFFFFFF


def ace_crc16(data: bytes) -> int:
    return ace_crc32(data) & 0xFFFF


# ---------------------------------------------------------------------------------------------
# headers


def header(body: bytes, crc: int | None = None) -> bytes:
    if crc is None:
        crc = ace_crc16(body)
    return struct.pack('<HH', crc, len(body)) + body


def comment_stream(text: bytes, rng: random.Random) -> bytes:
    """
    A comment in the format of `ACE.decompress_comment`, with literals only.
    """
    bw = BitWriter()
    bw.write(len(text), 15)
    freq: dict[int, int] = {}
    for b in text:
        freq[b] = freq.get(b, 0) + 1
    code = write_tree(bw, huffman_lengths(freq, MAXW), NUMMAIN, rng)
    for b in text:
        code.put(bw, b)
    return bw.getvalue(0)


def main_header(flags: int = 0, comment: bytes | None = None, advert: bytes | None = None, volume: int = 0,
                reserved2: bytes = b'', rng: random.Random | None = None, datetime: int = DOSDATE,
                raw_comment: bytes | None = None) -> bytes:
    rng = rng or random.Random(0)
    if comment is not None or raw_comment is not None:
        flags |= FLAG_COMMENT
    if advert is not None:
        flags |= FLAG_ADVERT
    body = struct.pack('<BH', 0, flags) + b'**ACE**' + struct.pack('<BBBBL', 20, 20, 2, volume, datetime) + bytes(8)
    if advert is not None:
        body += bytes([len(advert)]) + advert
    if comment is not None or raw_comment is not None:
        stream = raw_comment if raw_comment is not None else comment_stream(comment, rng)
        body += struct.pack('<H', len(stream)) + stream
    body += reserved2
    return header(body)


class Member:
    def __init__(self, name: bytes, data: bytes = b'', comptype: int = 0, *, attribs: int = 0x20,
                 dicbits: int = 10, comment: bytes | None = None, password: bytes | None = None,
                 flags: int = 0, datetime: int = DOSDATE, stream: bytes | None = None,
                 size: int | None = None, crc: int | None = None, compqual: int = 3,
                 ntsecurity: bytes | None = None, reserved2: bytes = b'', file64: bool = False,
                 tokens=None, block_size: int = 32767, literal_only: bool = False, raw_comment: bytes | None = None):
        self.name = name
        self.data = data
        self.comptype = comptype
        self.attribs = attribs
        self.dicbits = dicbits
        self.comment = comment
        self.raw_comment = raw_comment
        self.password = password
        self.flags = flags
        self.datetime = datetime
        self.stream = stream
        self.size = size
        self.crc = crc
        self.compqual = compqual
        self.ntsecurity = ntsecurity
        self.reserved2 = reserved2
        self.file64 = file64
        self.tokens = tokens
        self.block_size = block_size
        self.literal_only = literal_only


def encode_member(member: Member, history: bytes, rng: random.Random) -> tuple[bytes, int]:
    """
    The compressed stream of a member and the size of its data.
    """
    if member.stream is not None:
        return member.stream, member.size if member.size is not None else len(member.data)
    if member.comptype == 0:
        return member.data, len(member.data)
    bw = BitWriter()
    encoder = LzEncoder(bw, rng, member.block_size)
    if member.tokens is not None:
        size = 0
        for token in member.tokens:
            if token[0] == 'data':
                tokens = lz_tokens(token[1], history, rng, literal_only=member.literal_only)
                history += token[1]
                size += len(token[1])
                encoder.add(tokens)
            else:
                encoder.add([token])
        encoder.flush()
        return bw.getvalue(), member.size if member.size is not None else size
    encoder.add(lz_tokens(member.data, history, rng, literal_only=member.literal_only))
    encoder.flush()
    return bw.getvalue(), len(member.data)


def encrypt(data: bytes, password: bytes) -> bytes:
    if len(data) % 8:
        data += bytes(8 - len(data) % 8)
    bf = AceBlowfish(password)
    out = bytearray()
    lastl = lastr = 0
    for k in range(0, len(data), 8):
        pl, pr = struct.unpack('<LL', data[k:k + 8])
        # the decryption returns (r, l) of the block function; the encryption mirrors it
        cl, cr = bf._bf_encrypt_block(pl ^ lastl, pr ^ lastr)
        out += struct.pack('<LL', cl, cr)
        lastl, lastr = cl, cr
    check = AceBlowfish(password).decrypt(bytes(out))
    assert check == data, 'blowfish round trip failed'
    return bytes(out)


def archive(members: list[Member], *, flags: int = 0, comment: bytes | None = None, advert: bytes | None = None,
            volume: int = 0, prefix: bytes = b'', seed: int = 0, extra_headers: list[bytes] | None = None,
            main: bytes | None = None, raw_comment: bytes | None = None) -> bytes:
    """
    Writes an archive; the CRC of every member is the CRC of what the reference decodes.
    """
    rng = random.Random(seed)
    solid = bool(flags & FLAG_SOLID)
    out = bytearray(prefix)
    out += main if main is not None else main_header(
        flags, comment, advert, volume, rng=rng, raw_comment=raw_comment)
    for extra in extra_headers or []:
        out += extra
    engine = ACE()
    history = b''
    for member in members:
        if not solid:
            history = b''
        stream, size = encode_member(member, history, rng)
        dicsize = 1 << (member.dicbits + 10)
        crc = member.crc
        if crc is None:
            if member.attribs & 0x10 or size == 0:
                crc = ace_crc32(b'')
            else:
                if not solid:
                    engine = ACE()
                decoded = reference_decode(engine, member.comptype, stream, size, dicsize)
                crc = ace_crc32(decoded) if decoded is not None else 0
                if decoded is not None and solid:
                    history += decoded
        payload = stream
        hflags = FLAG_ADDSIZE | member.flags
        if member.password is not None:
            payload = encrypt(stream, member.password)
            hflags |= FLAG_PASSWORD
        if member.comment is not None or member.raw_comment is not None:
            hflags |= FLAG_COMMENT
        if member.ntsecurity is not None:
            hflags |= FLAG_NTSECURITY
        if solid:
            hflags |= FLAG_SOLID
        if member.file64:
            hflags |= FLAG_64BIT
            body = struct.pack('<BH', 3, hflags) + struct.pack('<QQ', len(payload), size)
        else:
            body = struct.pack('<BH', 1, hflags) + struct.pack('<LL', len(payload), size)
        body += struct.pack('<LLLBBHHH', member.datetime, member.attribs, crc, member.comptype,
                            member.compqual, member.dicbits, 0, len(member.name))
        body += member.name
        if member.comment is not None or member.raw_comment is not None:
            stream_ = member.raw_comment if member.raw_comment is not None else comment_stream(member.comment, rng)
            body += struct.pack('<H', len(stream_)) + stream_
        if member.ntsecurity is not None:
            body += struct.pack('<H', len(member.ntsecurity)) + member.ntsecurity
        body += member.reserved2
        out += header(body) + payload
    return bytes(out)


def recovery_header(kind: int = 2, size: int = 16) -> bytes:
    if kind == 2:
        body = struct.pack('<BH', 2, FLAG_ADDSIZE) + struct.pack('<L7sL', size, b'**ACE**', 0)
        body += struct.pack('<LLH', 0, 512, 0)
    elif kind == 4:
        body = struct.pack('<BH', 4, FLAG_ADDSIZE | FLAG_64BIT) + struct.pack('<Q7sQ', size, b'**ACE**', 0)
        body += struct.pack('<LLH', 0, 512, 0)
    else:
        body = struct.pack('<BH', 5, FLAG_ADDSIZE | FLAG_64BIT) + struct.pack('<Q7sQ', size, b'**ACE**', 0)
        body += struct.pack('<HHL', 1, 1, 512)
    return header(body) + bytes(size)


def unknown_header(kind: int = 9, add: int | None = None, wide: bool = False) -> bytes:
    flags = 0
    tail = b''
    if add is not None:
        flags |= FLAG_ADDSIZE
        if wide:
            flags |= FLAG_64BIT
            tail = struct.pack('<Q', add)
        else:
            tail = struct.pack('<L', add)
    return header(struct.pack('<BH', kind, flags) + tail) + bytes(add or 0)


# ---------------------------------------------------------------------------------------------
# questions


def text(lines: int, seed: int) -> bytes:
    rng = random.Random(seed)
    words = ['ace', 'archive', 'huffman', 'tree', 'lz77', 'window', 'solid', 'block', 'delta', 'sound']
    return b''.join((' '.join(rng.choice(words) for _ in range(rng.randrange(2, 9))) + '\r\n').encode()
                    for _ in range(lines))


def noise(size: int, seed: int) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


def exe_like(size: int, seed: int) -> bytes:
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < size:
        r = rng.random()
        if r < 0.15:
            out += b'\xE8' + struct.pack('<I', rng.randrange(0x1000))
        elif r < 0.25:
            out += b'\xE9' + struct.pack('<H', rng.randrange(0x400))
        else:
            out += bytes([rng.choice([0x55, 0x8B, 0xEC, 0x90, 0x83, 0xC4, 0x5D, 0xC3, 0x00])])
    return bytes(out[:size])


def fuzz_segment(prefix_tokens, mode_args, size_after: int, seed: int, tries: int = 400):
    """
    Searches random bit tails after a switch into the given mode for one that the reference
    decodes to the full size; returns a member or None.
    """
    rng = random.Random(seed)
    for _ in range(tries):
        bw = BitWriter()
        encoder = LzEncoder(bw, rng)
        size = 0
        history = b''
        for token in prefix_tokens:
            if token[0] == 'data':
                encoder.add(lz_tokens(token[1], history, rng))
                history += token[1]
                size += len(token[1])
            else:
                encoder.add([token])
        encoder.add([mode_token(*mode_args)])
        encoder.flush()
        for _ in range(rng.randrange(64, 2048)):
            bw.bits.append(1 if rng.random() < rng.choice([0.3, 0.5, 0.7]) else 0)
        stream = bw.getvalue()
        total = size + size_after
        try:
            decoded = reference_decode(ACE(), 2, stream, total, 1 << 10)
        except Hang:
            continue
        if decoded is not None and len(decoded) == total:
            return Member(b'fuzzed.bin', comptype=2, stream=stream, size=total)
    return None


def sound_member(seed: int, mode: int, size: int, prefix: bytes = b'') -> Member | None:
    """
    A member that switches into a SOUND mode and writes valid trees for every model of every
    channel, followed by random bits: every bit sequence is a sequence of valid symbols.
    """
    rng = random.Random(seed)
    for _ in range(20):
        bw = BitWriter()
        encoder = LzEncoder(bw, rng)
        if prefix:
            encoder.add(lz_tokens(prefix, b'', rng))
        encoder.add([mode_token(mode)])
        encoder.flush()
        channels = acefile.Sound.NUMCHANNELS[mode - ACE.MODE_SOUND_8]
        for _ in range(3 * channels):
            count = rng.choice([1, 2, 3, 5, 16, 40, 100])
            alphabet = sorted(rng.sample(range(acefile.Sound.TYPECODE), count))
            write_tree(bw, complete_lengths(alphabet, acefile.Sound.MAXCODEWIDTH), acefile.Sound.NUMCODES, rng)
        bw.write(32767, 15)
        for _ in range(size * 12 + 64):
            bw.bits.append(rng.randrange(2))
        stream = bw.getvalue()
        total = len(prefix) + size
        try:
            decoded = reference_decode(ACE(), 2, stream, total, 1 << 10)
        except Hang:
            continue
        if decoded is not None and len(decoded) == total:
            return Member(b'sound.bin', comptype=2, stream=stream, size=total)
    return None


def pic_member(seed: int, width: int, planes: int, rows: int, prefix: bytes = b'', tries: int = 300) -> Member | None:
    """
    A member that switches into the PIC mode with the given width and planes, followed by
    random bits that are searched until the reference decodes them to the full size.
    """
    rng = random.Random(seed)
    for _ in range(tries):
        bw = BitWriter()
        encoder = LzEncoder(bw, rng)
        if prefix:
            encoder.add(lz_tokens(prefix, b'', rng))
        encoder.add([mode_token(ACE.MODE_PIC)])
        encoder.flush()
        # golomb-rice codes with 12 and 2 remainder bits
        bw.write(width & 0xFFF, 12)
        for _ in range(width >> 12):
            bw.write(1, 1)
        bw.write(0, 1)
        bw.write(planes & 3, 2)
        for _ in range(planes >> 2):
            bw.write(1, 1)
        bw.write(0, 1)
        bias = rng.choice([0.3, 0.4, 0.5])
        for _ in range(rows * (width * 4 + 8) + 64):
            bw.bits.append(1 if rng.random() < bias else 0)
        stream = bw.getvalue()
        total = len(prefix) + width * rows
        try:
            decoded = reference_decode(ACE(), 2, stream, total, 1 << 10)
        except Hang:
            continue
        if decoded is not None and len(decoded) == total:
            return Member(b'pic.bin', comptype=2, stream=stream, size=total)
    return None


def ace_questions(folder, Questions):
    q = Questions('xtace')
    rng = random.Random(7)
    t1 = text(30, 1)
    t2 = text(200, 2)
    n1 = noise(300, 3)
    options = ['', '-l', '-j', '-d', '-v', '-L', '*.txt', 'hello.txt', 'sub*', '-e sub\\world.txt', '-x *.txt',
               '-D when', '-P name', '-r .*bin$', '-z wrld', 'nothing', '-p secret']

    # stored members
    stored = archive([
        Member(b'hello.txt', b'this is hello.txt'),
        Member(b'sub\\world.txt', b'this is world.txt', comment=b'a file comment'),
        Member(b'sub', attribs=0x10),
        Member(b'empty.bin', b''),
        Member(b'noise.bin', n1),
    ], comment=b'the archive comment')
    q.variants(stored, *options)
    q.damaged(stored)
    q.damaged(stored, '-L')
    q.flips(stored, range(0, 120))

    # names
    names = [b'a/b/c.txt', b'..\\..\\evil.txt', b'\\abs\\path.txt', b'C:\\drive.txt', b'CON', b'nul', b'LPT1',
             b'what?.txt', b'dir\\..\\..\\up.txt', b'x\x01y.txt', b'trail\\', b'..', b'.', b'', b'nul\x00after',
             b'\xc3\xa4\xc3\xb6.txt', b'\xff\xfe.txt', b'\\\\server\\share\\file.txt', b'a\\.\\b\\..\\c.txt',
             b'dup.txt', b'dup.txt', b'<>|"*.txt', b'..\\', b'a\\\\b.txt', b'sp ace.txt']
    for name in names:
        q.ask(archive([Member(name, b'data of ' + name)]))
    q.ask(archive([Member(name, b'data %d' % k) for k, name in enumerate(names)]))
    q.ask(archive([Member(name, b'data %d' % k) for k, name in enumerate(names)]), '-l')

    # dates
    for dt in (0, 0xFFFFFFFF, (44 << 25) | (2 << 21) | (30 << 16), (44 << 25) | (13 << 21) | (1 << 16),
               (44 << 25) | (2 << 21) | (29 << 16) | (23 << 11) | (59 << 5) | 29, (127 << 25) | (12 << 21) | (31 << 16)):
        q.ask(archive([Member(b'dated.txt', b'x', datetime=dt)]))

    # LZ77 (ACE 1.0)
    lz = archive([
        Member(b'hello.txt', t1, 1),
        Member(b'big.txt', t2, 1, dicbits=5),
        Member(b'noise.bin', n1, 1),
        Member(b'mixed.bin', t1[:200] + n1[:100] + t1[:300], 1, block_size=97),
    ])
    q.variants(lz, '', '-l', 'big.txt', 'mixed.bin', '-L')
    q.damaged(lz)
    q.damaged(lz, '-L')
    q.flips(lz, range(40, len(lz), max(1, len(lz) // 60)))
    for dicbits in (0, 1, 5, 12, 15):
        q.ask(archive([Member(b'd.txt', t1 * 3, 1, dicbits=dicbits)]))
    q.ask(archive([Member(b'lit.txt', t1, 1, literal_only=True)]))
    q.ask(archive([Member(b'one.txt', b'a' * 500, 1)]))
    q.ask(archive([Member(b'single.txt', b'z', 1)]))
    q.ask(archive([Member(b'tiny.txt', b'zz', 1, block_size=1)]))
    q.ask(archive([Member(b'far.bin', n1 + bytes(9000) + n1, 1)]))
    # a type code in an ACE 1.0 stream
    q.ask(archive([Member(b'typed.bin', comptype=1, tokens=[('data', t1[:100]), mode_token(0), ('data', t1[:50])])]))
    # wrong sizes
    for size in (0, len(t1) - 1, len(t1) + 1, len(t1) + 1000):
        member = Member(b'size.txt', t1, 1)
        stream, _ = encode_member(member, b'', random.Random(0))
        q.ask(archive([Member(b'size.txt', comptype=1, stream=stream, size=size)]))
        q.ask(archive([Member(b'size.txt', comptype=1, stream=stream, size=size, crc=ace_crc32(t1))]))
    q.ask(archive([Member(b'crc.txt', t1, 1, crc=0x12345678)]))
    q.ask(archive([Member(b'crc.txt', t1, 1, crc=0x12345678)]), '-L')
    q.ask(archive([Member(b'odd.txt', comptype=1, stream=encode_member(Member(b'', t1, 1), b'', random.Random(0))[0][:-3],
                          size=len(t1))]))
    for comptype in (3, 7, 255):
        q.ask(archive([Member(b'method.txt', comptype=comptype, stream=b'abcd', size=4)]))

    # blocked (ACE 2.0)
    e1 = exe_like(600, 4)
    blocked = [
        [('data', t1)],
        [('data', t1[:300]), mode_token(ACE.MODE_LZ77_EXE, 1), ('data', e1), mode_token(ACE.MODE_LZ77), ('data', t1[:100])],
        [mode_token(ACE.MODE_LZ77_EXE, 0), ('data', e1)],
        [mode_token(ACE.MODE_LZ77_DELTA, 4, 400), ('data', n1[:200] + bytes(200)), mode_token(ACE.MODE_LZ77), ('data', t1[:64])],
        [mode_token(ACE.MODE_LZ77_DELTA, 2, 64), ('data', bytes(range(64))), mode_token(ACE.MODE_LZ77_DELTA, 3, 99),
         ('data', bytes(range(99)))],
        [mode_token(ACE.MODE_LZ77_DELTA, 3, 10), ('data', bytes(10))],
        [mode_token(ACE.MODE_LZ77_DELTA, 5, 40), ('data', bytes(20)), mode_token(ACE.MODE_LZ77), ('data', bytes(30))],
        [mode_token(ACE.MODE_LZ77_DELTA, 0, 40), ('data', bytes(40))],
        [('data', e1[:100]), mode_token(ACE.MODE_LZ77_EXE, 1), ('data', b'\x90' * 10 + b'\xE8\x01\x02'),
         mode_token(ACE.MODE_LZ77), ('data', b'\x03\x04\x90\x90')],
        [mode_token(9), ('data', t1[:10])],
        [mode_token(ACE.MODE_LZ77), mode_token(ACE.MODE_LZ77), ('data', t1[:10])],
    ]
    for k, tokens in enumerate(blocked):
        q.ask(archive([Member(b'blocked%d.bin' % k, comptype=2, tokens=tokens, block_size=150)], flags=FLAG_V20))
    blocked_archive = archive([Member(b'blocked%d.bin' % k, comptype=2, tokens=tokens) for k, tokens in enumerate(blocked[:5])],
                              flags=FLAG_V20)
    q.variants(blocked_archive, '', '-l', 'blocked3.bin', '-L')
    q.damaged(blocked_archive)
    # SOUND and PIC segments, found by a search over random bit streams
    found = 0
    for k, (mode_args, after) in enumerate([
        ((ACE.MODE_SOUND_8,), 64), ((ACE.MODE_SOUND_16,), 64), ((ACE.MODE_SOUND_32A,), 64),
        ((ACE.MODE_SOUND_32B,), 64), ((ACE.MODE_PIC,), 48), ((ACE.MODE_PIC,), 200),
        ((ACE.MODE_SOUND_8,), 400), ((ACE.MODE_SOUND_16,), 400),
    ]):
        for prefix in ([], [('data', t1[:40])]):
            member = fuzz_segment(prefix, mode_args, after, seed=1000 * k + len(prefix))
            if member is None:
                continue
            found += 1
            data = archive([member], flags=FLAG_V20)
            q.ask(data)
            q.ask(data[:len(data) - 6])
            q.ask(archive([member, Member(b'after.txt', t1[:50], 1)], flags=FLAG_V20 | FLAG_SOLID))
    for k, (mode, size, prefix) in enumerate([
        (ACE.MODE_SOUND_8, 64, b''), (ACE.MODE_SOUND_16, 64, b''), (ACE.MODE_SOUND_32A, 64, b''),
        (ACE.MODE_SOUND_32B, 64, b''), (ACE.MODE_SOUND_8, 400, t1[:40]), (ACE.MODE_SOUND_16, 1000, b''),
        (ACE.MODE_SOUND_32A, 800, t1[:12]), (ACE.MODE_SOUND_32B, 1200, b''), (ACE.MODE_SOUND_8, 4, b''),
    ]):
        member = sound_member(k, mode, size, prefix)
        if member is None:
            continue
        found += 1
        data = archive([member], flags=FLAG_V20)
        q.ask(data)
        q.ask(data, '-L')
        q.ask(data[:len(data) - 6])
        q.ask(archive([member, Member(b'after.txt', t1[:50], 1)], flags=FLAG_V20 | FLAG_SOLID))
    for k, (width, planes, rows, prefix) in enumerate([
        (4, 1, 2, b''), (8, 0, 2, b''), (6, 2, 3, b''), (5, 3, 2, b''), (16, 4, 2, b''), (7, 1, 4, t1[:8]),
        (3, 2, 5, b''), (10, 5, 1, b''),
    ]):
        member = pic_member(100 + k, width, planes, rows, prefix)
        if member is None:
            continue
        found += 1
        data = archive([member], flags=FLAG_V20)
        q.ask(data)
        q.ask(data[:len(data) - 6])
    print(F'xtace: {found} SOUND/PIC streams found')
    # random streams in SOUND and PIC mode that fail or decode to less
    for k in range(40):
        r = random.Random(k)
        bw = BitWriter()
        encoder = LzEncoder(bw, r)
        mode = r.choice([ACE.MODE_SOUND_8, ACE.MODE_SOUND_16, ACE.MODE_SOUND_32A, ACE.MODE_SOUND_32B, ACE.MODE_PIC])
        encoder.add([mode_token(mode)])
        encoder.flush()
        for _ in range(r.randrange(16, 600)):
            bw.bits.append(r.randrange(2))
        stream = bw.getvalue()
        size = r.choice([4, 8, 64, 100, 128])
        try:
            reference_decode(ACE(), 2, stream, size, 1024)
        except Hang:
            continue
        q.ask(archive([Member(b'random.bin', comptype=2, stream=stream, size=size)], flags=FLAG_V20))

    # solid archives
    solid = archive([
        Member(b'one.txt', t1, 1),
        Member(b'two.txt', t1[::-1] + t1, 1),
        Member(b'dir', attribs=0x10),
        Member(b'three.txt', t1 + t2[:500], 2),
        Member(b'stored.txt', b'stored inside a solid archive'),
        Member(b'four.txt', t2[:300] + t1, 1),
    ], flags=FLAG_SOLID | FLAG_V20)
    q.variants(solid, '', '-l', 'two.txt', 'four.txt', 'three.txt', 'one.txt', '-x one.txt', '-L', 'stored.txt')
    q.damaged(solid)
    q.damaged(solid, 'four.txt')
    # a member of a solid archive that fails breaks the ones after it
    broken = bytearray(solid)
    broken[len(solid) // 3] ^= 0x10
    q.variants(bytes(broken), '', 'four.txt', '-L')
    q.ask(archive([Member(b'one.txt', t1, 1), Member(b'two.txt', t1, 1, crc=1), Member(b'three.txt', t1, 1)],
                  flags=FLAG_SOLID), 'three.txt')
    q.ask(archive([Member(b'one.txt', t1, 1)], flags=FLAG_SOLID | FLAG_MULTIVOLUME, volume=1))
    q.ask(archive([Member(b'one.txt', t1, 1)], flags=FLAG_MULTIVOLUME, volume=1))
    q.ask(archive([Member(b'one.txt', t1, 1)], flags=FLAG_SOLID | FLAG_MULTIVOLUME, volume=0))

    # encryption
    for password in (b'secret', b'infected', b'x' * 60, b'\xc3\xa4'):
        enc_archive = archive([
            Member(b'plain.txt', b'not encrypted'),
            Member(b'locked.txt', t1, 1, password=password),
            Member(b'locked.bin', n1[:77], 0, password=password),
        ])
        pw = password.decode('latin1')
        for argv in ('', '-l', 'locked.txt', '-p secret', '-p wrong', '-p infected', '-L -p wrong'):
            q.ask(enc_archive, *argv.split())
        if password == b'x' * 60:
            q.ask(enc_archive, '-p', 'x' * 50)
            q.ask(enc_archive, '-p', 'x' * 49)
        if password == b'\xc3\xa4':
            q.ask(enc_archive, '-p', 'h:c3a4')
            q.ask(enc_archive, '-p', '\u00e4')
    q.ask(archive([Member(b'locked.txt', t1, 1, password=b'secret')], flags=FLAG_SOLID), '-p', 'secret')
    q.ask(archive([Member(b'locked.txt', t1, 2, password=b'secret')], flags=FLAG_V20), '-p', 'secret')
    q.ask(archive([Member(b'bad.txt', comptype=0, stream=b'1234567', size=7, flags=FLAG_PASSWORD)]), '-p', 'secret')

    # headers
    q.ask(archive([Member(b'a.txt', b'a')], prefix=b'SFX stub ' * 20))
    q.ask(archive([Member(b'a.txt', b'a')], prefix=b'**ACE**' + b'x' * 40))
    q.ask(archive([Member(b'a.txt', b'a')], prefix=bytes(5)))
    q.ask(archive([Member(b'a.txt', b'a')], advert=b'UNREGISTERED VERSION'))
    q.ask(archive([Member(b'a.txt', b'a')], comment=b''))
    q.ask(archive([Member(b'a.txt', b'a')], comment=t1[:300]))
    q.ask(archive([Member(b'a.txt', b'a', comment=b'\xff\xfe broken utf-8')]))
    q.ask(archive([Member(b'a.txt', b'a', comment=b'')]))
    q.ask(archive([Member(b'a.txt', b'a', raw_comment=b'\x00\x01')]))
    q.ask(archive([Member(b'a.txt', b'a', raw_comment=b'')]))
    q.ask(archive([Member(b'a.txt', b'a')], raw_comment=b'\xff' * 8))
    q.ask(archive([Member(b'a.txt', b'a', ntsecurity=b'\x01\x02\x03')]))
    q.ask(archive([Member(b'a.txt', b'a', reserved2=b'tail')]))
    q.ask(archive([Member(b'a.txt', b'a', file64=True)]))
    q.ask(archive([Member(b'a.txt', b'a', flags=FLAG_64BIT)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[recovery_header(2)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[recovery_header(4)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[recovery_header(5)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[unknown_header(9)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[unknown_header(9, 12)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[unknown_header(200, 3, wide=True)]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[header(struct.pack('<BH', 2, 0) + bytes(30))]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[header(struct.pack('<BH', 2, 5) + bytes(30))]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[header(struct.pack('<BH', 4, 1) + bytes(40))]))
    q.ask(archive([Member(b'a.txt', b'a')], extra_headers=[main_header()]))
    q.ask(archive([Member(b'a.txt', b'a')], main=header(struct.pack('<BH', 0, 1) + b'**ACE**' + bytes(16))))
    q.ask(archive([Member(b'a.txt', b'a')], main=header(struct.pack('<BH', 0, 0) + b'**ECA**' + bytes(16))))
    q.ask(archive([Member(b'a.txt', b'a')], main=header(struct.pack('<BH', 0, 0) + b'**ACE**' + bytes(8))))
    q.ask(archive([Member(b'a.txt', b'a')], main=header(struct.pack('<BH', 0, 0) + b'**ACE**' + bytes(16), crc=0)))
    q.ask(archive([Member(b'a.txt', b'a')], main=header(struct.pack('<BH', 0, FLAG_ADVERT) + b'**ACE**' + bytes(16) + b'\x09ab')))
    q.ask(archive([Member(b'a.txt', b'a')], main=header(struct.pack('<BH', 0, FLAG_COMMENT) + b'**ACE**' + bytes(16) + b'\x09')))
    q.ask(archive([]))
    q.ask(main_header())
    q.ask(main_header()[:-1])
    q.ask(b'')
    q.ask(b'1234567**ACE**')
    # continued members
    q.ask(archive([Member(b'part.txt', b'first', flags=FLAG_CONTNEXT), Member(b'part.txt', b' second', flags=FLAG_CONTPREV)]))
    q.ask(archive([Member(b'part.txt', b'first', flags=FLAG_CONTNEXT),
                   Member(b'part.txt', b' mid', flags=FLAG_CONTPREV | FLAG_CONTNEXT),
                   Member(b'part.txt', b' last', flags=FLAG_CONTPREV)]))
    q.ask(archive([Member(b'part.txt', b'orphan', flags=FLAG_CONTPREV), Member(b'b.txt', b'b')]))
    q.ask(archive([Member(b'a.txt', b'a'), Member(b'part.txt', b'orphan', flags=FLAG_CONTPREV)]))
    q.ask(archive([Member(b'part.txt', b'first', flags=FLAG_CONTNEXT), Member(b'other.txt', b'x', flags=FLAG_CONTPREV)]))
    q.ask(archive([Member(b'part.txt', b'first', flags=FLAG_CONTNEXT), Member(b'other.txt', b'x')]))
    q.ask(archive([Member(b'part.txt', b'first', flags=FLAG_CONTNEXT)]))
    q.ask(archive([Member(b'part.txt', b'first', flags=FLAG_CONTNEXT), Member(b'part.txt', b' second', flags=FLAG_CONTPREV)],
                  flags=FLAG_MULTIVOLUME))
    q.ask(archive([Member(b'part.txt', t1[:100], flags=FLAG_CONTNEXT, crc=0),
                   Member(b'part.txt', t1[100:], flags=FLAG_CONTPREV, crc=ace_crc32(t1))]))
    q.save(folder)
