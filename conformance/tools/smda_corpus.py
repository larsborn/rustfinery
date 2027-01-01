"""
Synthetic, benign PE32, PE32+ and ELF executables for the differential tests of the smda port
(`smda_vectors.py`) and of the unit `vmemref` (`vmemref_questions.py`). Everything is written
byte by byte from a seed: functions with prologues and epilogues, references to strings and
data, pointer chains, calls, register calls, import calls, tail calls, push/ret jumps,
conditional branches, loops, jump tables (absolute, relative, inline and in a data section),
alignment padding, functions that are only reachable through data, and junk between
functions. Nothing here is ever executed.

    from smda_corpus import corpus
    for name, data, info in corpus(): ...
"""
from __future__ import annotations

import random
import struct

# -------------------------------------------------------------------------------------------
# a tiny assembler with labels


class Asm:
    def __init__(self, bits: int):
        self.bits = bits
        self.items: list = []  # bytes | (kind, label, size, extra)
        self.labels: dict[str, int] = {}

    def here(self) -> int:
        return sum(len(i) if isinstance(i, (bytes, bytearray)) else i[2] for i in self.items)

    def label(self, name: str):
        self.labels[name] = self.here()

    def b(self, data: bytes):
        self.items.append(bytes(data))

    def rel32(self, label: str):
        self.items.append(('rel32', label, 4, 0))

    def rel8(self, label: str):
        self.items.append(('rel8', label, 1, 0))

    def abs32(self, label: str, addend=0):
        self.items.append(('abs32', label, 4, addend))

    def abs64(self, label: str):
        self.items.append(('abs64', label, 8, 0))

    def rip32(self, label: str, tail: int = 0):
        """A RIP-relative displacement; `tail` is the number of instruction bytes that follow."""
        self.items.append(('rip32', label, 4, tail))

    def tabrel32(self, label: str, base: str):
        self.items.append(('tabrel32', label, 4, base))

    def assemble(self, origin: int, resolve) -> bytes:
        out = bytearray()
        for item in self.items:
            if isinstance(item, (bytes, bytearray)):
                out += item
                continue
            kind, label, size, extra = item
            here = origin + len(out)
            if kind == 'rel32':
                out += struct.pack('<i', resolve(label) - (here + 4))
            elif kind == 'rel8':
                d = resolve(label) - (here + 1)
                assert -128 <= d < 128, (label, d)
                out += struct.pack('<b', d)
            elif kind == 'abs32':
                out += struct.pack('<I', (resolve(label) + extra) & 0xFFFFFFFF)
            elif kind == 'abs64':
                out += struct.pack('<Q', resolve(label))
            elif kind == 'rip32':
                out += struct.pack('<i', resolve(label) - (here + 4 + extra))
            elif kind == 'tabrel32':
                out += struct.pack('<i', resolve(label) - resolve(extra))
        return bytes(out)


# -------------------------------------------------------------------------------------------
# program generator


WORDS = [
    b'Hello, world!', b'kernel32.dll', b'http://test.example.com/index.html', b'LoadLibraryA', b'harmless string',
    b'GetProcAddress', b'refinery', b'0123456789ABCDEF', b'configuration', b'%s: error %d\n', b'user32.dll',
    b'The quick brown fox jumps over the lazy dog', b'SOFTWARE\\Example\\Key', b'password', b'data.bin',
]


class Program:
    """Generates the code and data of a random program."""

    def __init__(self, rng: random.Random, bits: int, nfunc: int, features: set[str]):
        self.rng = rng
        self.bits = bits
        self.nfunc = nfunc
        self.features = features
        self.code = Asm(bits)
        self.rdata = Asm(bits)
        self.data = Asm(bits)
        self.imports: list[str] = []
        self.exports: list[str] = []
        self.functions: list[str] = []
        self.data_only: set[str] = set()
        self.pdata: list[tuple[str, str]] = []
        self.symbols: list[str] = []

    # data ----------------------------------------------------------------------------------

    def build_data(self):
        r = self.rng
        self.strings = []
        for k in range(r.randint(3, 8)):
            name = F'str{k}'
            self.rdata.label(name)
            w = r.choice(WORDS)
            if r.random() < 0.3:
                self.rdata.b(w.decode('latin1').encode('utf-16le') + b'\0\0')
            else:
                self.rdata.b(w + b'\0')
            while self.rdata.here() % 4:
                self.rdata.b(b'\0')
            self.strings.append(name)
        # a table of string pointers
        self.rdata.label('strtab')
        for s in self.strings:
            if self.bits == 64:
                self.rdata.abs64(s)
            else:
                self.rdata.abs32(s)
        # pointer chains in .data
        self.data.b(struct.pack('<I', r.randint(0, 0xFFFFFFFF)) * 2)
        self.pointers = []
        for k in range(r.randint(2, 5)):
            name = F'ptr{k}'
            self.data.label(name)
            target = r.choice(self.strings + self.pointers + ['strtab'])
            if self.bits == 64:
                self.data.abs64(target)
            else:
                self.data.abs32(target)
            if r.random() < 0.5:
                # a second item for deref counts above 1
                t2 = r.choice(self.strings)
                if self.bits == 64:
                    self.data.abs64(t2)
                else:
                    self.data.abs32(t2)
            self.pointers.append(name)
        self.data.label('counter')
        self.data.b(struct.pack('<I', r.randint(0, 100)) + b'\0' * 12)
        self.data.label('buffer')
        self.data.b(bytes(r.randint(0, 255) for _ in range(r.randint(8, 40))))
        # function pointer table (vtable)
        self.data.label('vtable')
        self.vtable_size = 0

    def datum(self):
        return self.rng.choice(self.strings + self.pointers + ['counter', 'buffer', 'strtab'])

    # code ----------------------------------------------------------------------------------

    def pad(self):
        r = self.rng
        kind = r.random()
        if kind < 0.4:
            while self.code.here() % 16:
                self.code.b(b'\xCC')
        elif kind < 0.6:
            while self.code.here() % 16:
                self.code.b(b'\x90')
        elif kind < 0.75:
            gap = (-self.code.here()) % 16
            nops = {1: b'\x90', 2: b'\x66\x90', 3: b'\x0f\x1f\x00', 4: b'\x0f\x1f\x40\x00', 5: b'\x0f\x1f\x44\x00\x00',
                    6: b'\x66\x0f\x1f\x44\x00\x00', 7: b'\x0f\x1f\x80\x00\x00\x00\x00',
                    8: b'\x0f\x1f\x84\x00\x00\x00\x00\x00'}
            while gap:
                n = min(gap, 8)
                self.code.b(nops[n])
                gap -= n
        elif kind < 0.85 and 'junk' in self.features:
            self.code.b(bytes(r.randint(0, 255) for _ in range(r.randint(1, 12))))
        elif kind < 0.92:
            self.code.b(b'\0' * r.randint(1, 6))

    def prologue(self):
        r = self.rng
        if self.bits == 32:
            self.code.b(r.choice([b'\x55\x8B\xEC', b'\x55\x89\xE5', b'\x8B\xFF\x55\x8B\xEC', b'\x53\x56', b'\x56',
                                  b'\x55\x8B\xEC\x83\xEC\x10']))
        else:
            self.code.b(r.choice([b'\x55\x48\x89\xE5', b'\x48\x83\xEC\x28', b'\x40\x53\x48\x83\xEC\x20', b'\x53',
                                  b'\x48\x89\x5C\x24\x08']))

    def epilogue(self):
        r = self.rng
        if self.bits == 32:
            self.code.b(r.choice([b'\x5D\xC3', b'\xC9\xC3', b'\x5E\x5B\xC3', b'\xC2\x08\x00', b'\xC3']))
        else:
            self.code.b(r.choice([b'\x5D\xC3', b'\x48\x83\xC4\x28\xC3', b'\x5B\xC3', b'\xC3', b'\xF3\xC3']))

    def data_ref(self):
        r, c = self.rng, self.code
        d = self.datum()
        if self.bits == 32:
            k = r.randint(0, 7)
            if k == 0:
                c.b(b'\x68'); c.abs32(d)
            elif k == 1:
                c.b(bytes([0xB8 + r.randint(0, 3)])); c.abs32(d)
            elif k == 2:
                c.b(b'\x8D\x05'); c.abs32(d)
            elif k == 3:
                c.b(b'\xA1'); c.abs32(d)
            elif k == 4:
                c.b(b'\xC7\x05'); c.abs32(d); c.b(struct.pack('<I', r.randint(0, 0xFFFF)))
            elif k == 5:
                c.b(b'\x8B\x0D'); c.abs32(d)
            elif k == 6:
                c.b(b'\xFF\x35'); c.abs32(d)
            else:
                c.b(b'\x8B\x04\x85'); c.abs32(d)
        else:
            k = r.randint(0, 6)
            if k == 0:
                c.b(b'\x48\x8D' + bytes([0x05 + 8 * r.randint(0, 2)])); c.rip32(d)
            elif k == 1:
                c.b(b'\x8B\x05'); c.rip32(d)
            elif k == 2:
                c.b(b'\x48\x8B\x05'); c.rip32(d)
            elif k == 3:
                c.b(b'\x48\xB8'); c.abs64(d)
            elif k == 4:
                c.b(b'\xC7\x05'); c.rip32(d, 4); c.b(struct.pack('<I', r.randint(0, 0xFFFF)))
            elif k == 5:
                c.b(b'\x4C\x8D\x05'); c.rip32(d)
            else:
                c.b(b'\x48\x8D\x0D'); c.rip32(d)

    def filler(self):
        r = self.rng
        if self.bits == 32:
            self.code.b(r.choice([b'\x31\xC0', b'\x85\xC0', b'\x8B\x45\x08', b'\x89\x45\xFC', b'\x40', b'\x83\xC0\x05',
                                  b'\x33\xD2', b'\x8B\xF0', b'\x0F\xB6\xC0', b'\x6A\x00', b'\x50', b'\x59']))
        else:
            self.code.b(r.choice([b'\x31\xC0', b'\x48\x85\xC0', b'\x48\x8B\xC8', b'\x89\xC2', b'\x48\xFF\xC0',
                                  b'\x48\x83\xC0\x05', b'\x33\xD2', b'\x0F\xB6\xC0', b'\x4C\x8B\xC1']))

    def call(self, target: str):
        self.code.b(b'\xE8'); self.code.rel32(target)

    def function(self, index: int):
        r, c = self.rng, self.code
        name = self.functions[index]
        c.label(name)
        start = name
        self.prologue()
        uid = 0

        def fresh():
            nonlocal uid
            uid += 1
            return F'{name}_l{uid}'

        steps = r.randint(2, 9)
        for _ in range(steps):
            k = r.random()
            if k < 0.30:
                self.data_ref()
            elif k < 0.42 and index + 1 < len(self.functions):
                self.call(r.choice(self.functions[index + 1:]))
            elif k < 0.48 and index > 0:
                self.call(r.choice(self.functions[:index]))
            elif k < 0.55 and self.imports and 'imports' in self.features:
                imp = F'iat{r.randrange(len(self.imports))}'
                if self.bits == 32:
                    c.b(b'\xFF\x15'); c.abs32(imp)
                else:
                    c.b(b'\xFF\x15'); c.rip32(imp)
            elif k < 0.60 and 'regcall' in self.features:
                target = r.choice(self.functions)
                if self.bits == 32:
                    reg = r.randint(0, 3)
                    c.b(bytes([0xB8 + reg])); c.abs32(target)
                    if r.random() < 0.5:
                        self.filler()
                    c.b(bytes([0xFF, 0xD0 + reg]))
                else:
                    c.b(b'\x48\x8D\x05'); c.rip32(target)
                    c.b(b'\xFF\xD0')
            elif k < 0.66:
                # if/else
                skip = fresh()
                self.filler()
                c.b(r.choice([b'\x74', b'\x75', b'\x7C', b'\x7F', b'\x72'])); c.rel8(skip)
                self.data_ref() if r.random() < 0.5 else self.filler()
                self.filler()
                c.label(skip)
            elif k < 0.70:
                # loop
                top = fresh()
                if self.bits == 32:
                    c.b(b'\xB9' + struct.pack('<I', r.randint(1, 10)))
                else:
                    c.b(b'\xB9' + struct.pack('<I', r.randint(1, 10)))
                c.label(top)
                self.filler()
                if r.random() < 0.5:
                    c.b(b'\xE2'); c.rel8(top)
                else:
                    c.b(b'\x49' if self.bits == 32 else b'\xFF\xC9'); c.b(b'\x75'); c.rel8(top)
            elif k < 0.78 and 'switch' in self.features:
                self.switch(name, fresh)
            elif k < 0.82:
                # a second block reached by a long conditional jump
                far = fresh()
                after = fresh()
                c.b(b'\x0F\x84'); c.rel32(far)
                self.filler()
                c.b(b'\xE9'); c.rel32(after)
                c.label(far)
                self.data_ref()
                c.label(after)
            else:
                self.filler()
        k = r.random()
        if k < 0.08 and index + 1 < len(self.functions) and 'tailcall' in self.features:
            c.b(b'\xE9'); c.rel32(self.functions[index + 1])
        elif k < 0.12 and 'pushret' in self.features:
            target = fresh()
            if self.bits == 32:
                c.b(b'\x68'); c.abs32(target); c.b(b'\xC3')
                c.label(target)
                self.filler()
                self.epilogue()
            else:
                self.epilogue()
        elif k < 0.15:
            c.b(b'\xCC')
        else:
            self.epilogue()
        end = fresh()
        c.label(end)
        self.pdata.append((start, end))

    def switch(self, name, fresh):
        r, c = self.rng, self.code
        n = r.randint(2, 6)
        default = fresh()
        cases = [fresh() for _ in range(n)]
        done = fresh()
        table = fresh()
        style = r.random()
        if self.bits == 32:
            c.b(b'\x83\xF8' + bytes([n - 1]))
            c.b(b'\x0F\x87'); c.rel32(default)
            if style < 0.5:
                c.b(b'\xFF\x24\x85'); c.abs32(table)
            else:
                c.b(b'\x8B\x04\x85'); c.abs32(table); c.b(b'\xFF\xE0')
            inline = r.random() < 0.5
            if inline:
                while c.here() % 4:
                    c.b(b'\xCC')
                c.label(table)
                for case in cases:
                    c.abs32(case)
            else:
                self.rdata.label(table)
                for case in cases:
                    self.rdata.abs32(case)
            for case in cases:
                c.label(case)
                self.data_ref() if r.random() < 0.5 else self.filler()
                c.b(b'\xE9'); c.rel32(done)
            c.label(default)
            self.filler()
            c.label(done)
        else:
            c.b(b'\x83\xF9' + bytes([n - 1]))
            c.b(b'\x0F\x87'); c.rel32(default)
            if style < 0.6:
                # lea rdx, [rip+table]; movsxd rax, dword ptr [rdx+rcx*4]; add rax, rdx; jmp rax
                c.b(b'\x48\x8D\x15'); c.rip32(table)
                c.b(b'\x48\x63\x04\x8A')
                c.b(b'\x48\x01\xD0')
                c.b(b'\xFF\xE0')
                while c.here() % 4:
                    c.b(b'\xCC')
                c.label(table)
                for case in cases:
                    c.tabrel32(case, table)
            else:
                # lea rax, [rip+table]; mov rax, qword ptr [rax+rcx*8]; jmp rax (explicit 64-bit table)
                c.b(b'\x48\x8D\x05'); c.rip32(table)
                c.b(b'\x48\x8B\x04\xC8')
                c.b(b'\xFF\xE0')
                while c.here() % 8:
                    c.b(b'\xCC')
                c.label(table)
                for case in cases:
                    c.abs64(case)
            for case in cases:
                c.label(case)
                self.data_ref() if r.random() < 0.5 else self.filler()
                c.b(b'\xE9'); c.rel32(done)
            c.label(default)
            self.filler()
            c.label(done)

    def build(self):
        r = self.rng
        self.functions = [F'f{k}' for k in range(self.nfunc)]
        if 'imports' in self.features:
            self.imports = r.sample(['CreateFileA', 'ReadFile', 'CloseHandle', 'GetProcAddress', 'LoadLibraryA',
                                     'VirtualAlloc', 'ExitProcess', 'Sleep'], r.randint(1, 4))
        self.build_data()
        # slots that the import calls of ELF files go through
        for k in range(len(self.imports)):
            self.data.label(F'got{k}')
            self.data.b(b'\0' * (self.bits // 8))
        # functions only referenced through the vtable
        for f in self.functions[1:]:
            if r.random() < 0.2:
                self.data_only.add(f)
        for f in sorted(self.data_only):
            if self.bits == 64:
                self.data.abs64(f)
            else:
                self.data.abs32(f)
        for k in range(len(self.functions)):
            self.function(k)
            self.pad()
        if 'exports' in self.features:
            self.exports = r.sample(self.functions, r.randint(1, min(3, len(self.functions))))
        self.symbols = list(self.functions)


# -------------------------------------------------------------------------------------------
# containers


def _align(v, a):
    return (v + a - 1) // a * a


def build_pe(prog: Program, reloc_base: int | None = None, pdata: bool = True):
    bits = prog.bits
    image_base = reloc_base or (0x400000 if bits == 32 else 0x140000000)
    fa, sa = 0x200, 0x1000
    text_rva = 0x1000
    code_size = prog.code.here()
    rdata_rva = text_rva + _align(max(code_size, 1), sa)
    # imports are appended to rdata
    ptr = 8 if bits == 64 else 4
    rdata_size = prog.rdata.here()
    imp_off = _align(rdata_size, 8)
    names = prog.imports
    import_blob_size = 0
    if names:
        import_blob_size = 40 + 2 * ptr * (len(names) + 1) + 16 + sum(len(n) + 4 for n in names) + 16
    exp_off = _align(imp_off + import_blob_size, 8)
    exports = prog.exports
    export_size = 0
    if exports:
        export_size = 40 + 10 * len(exports) + 16 + sum(len(n) + 1 for n in exports) + 8
    pdata_off = _align(exp_off + export_size, 8)
    total_rdata = pdata_off
    data_rva = rdata_rva + _align(total_rdata, sa)
    data_size = prog.data.here()
    pdata_rva = data_rva + _align(max(data_size, 1), sa)
    use_pdata = pdata and bits == 64
    labels = {}

    def resolve(label):
        if label in labels:
            return labels[label]
        if label in prog.code.labels:
            return image_base + text_rva + prog.code.labels[label]
        if label in prog.rdata.labels:
            return image_base + rdata_rva + prog.rdata.labels[label]
        if label in prog.data.labels:
            return image_base + data_rva + prog.data.labels[label]
        raise KeyError(label)

    # imports
    imp = bytearray()
    import_dir = (0, 0)
    iat_dir = (0, 0)
    if names:
        base = rdata_rva + imp_off
        desc = 0
        ilt = 40
        iat = ilt + ptr * (len(names) + 1)
        dll = iat + ptr * (len(names) + 1)
        imp = bytearray(import_blob_size)
        imp[dll:dll + 13] = b'kernel32.dll\0'
        pos = _align(dll + 13, 2)
        fmt = '<Q' if ptr == 8 else '<I'
        for k, n in enumerate(names):
            struct.pack_into(fmt, imp, ilt + ptr * k, base + pos)
            struct.pack_into(fmt, imp, iat + ptr * k, base + pos)
            labels[F'iat{k}'] = image_base + base + iat + ptr * k
            imp[pos:pos + 2 + len(n) + 1] = b'\0\0' + n.encode() + b'\0'
            pos = _align(pos + 2 + len(n) + 1, 2)
        struct.pack_into('<IIIII', imp, desc, base + ilt, 0, 0, base + dll, base + iat)
        import_dir = (base, 40)
        iat_dir = (base + iat, ptr * (len(names) + 1))
    # exports
    exp = bytearray()
    export_dir = (0, 0)
    if exports:
        base = rdata_rva + exp_off
        exp = bytearray(export_size)
        eat = 40
        npt = eat + 4 * len(exports)
        nord = npt + 4 * len(exports)
        pos = nord + 2 * len(exports)
        dllname = pos
        exp[pos:pos + 9] = b'test.dll\0'
        pos += 9
        order = sorted(range(len(exports)), key=lambda k: exports[k])
        for j, k in enumerate(order):
            n = exports[k]
            struct.pack_into('<I', exp, npt + 4 * j, base + pos)
            struct.pack_into('<H', exp, nord + 2 * j, k)
            exp[pos:pos + len(n) + 1] = n.encode() + b'\0'
            pos += len(n) + 1
        for k, n in enumerate(exports):
            struct.pack_into('<I', exp, eat + 4 * k, resolve(n) - image_base)
        struct.pack_into('<IIHHIIIIIII', exp, 0, 0, 0, 0, 0, base + dllname, 1, len(exports), len(exports),
                         base + eat, base + npt, base + nord)
        export_dir = (base, export_size)
    text = prog.code.assemble(image_base + text_rva, resolve)
    rdata = prog.rdata.assemble(image_base + rdata_rva, resolve)
    rdata = rdata + b'\0' * (imp_off - len(rdata)) + bytes(imp)
    rdata = rdata + b'\0' * (exp_off - len(rdata)) + bytes(exp)
    data = prog.data.assemble(image_base + data_rva, resolve)
    pdata_raw = b''
    if use_pdata:
        for s, e in prog.pdata:
            pdata_raw += struct.pack('<III', resolve(s) - image_base, resolve(e) - image_base, 0)
    sections = [
        (b'.text', text_rva, text, 0x60000020),
        (b'.rdata', rdata_rva, rdata, 0x40000040),
        (b'.data', data_rva, data, 0xC0000040),
    ]
    if use_pdata:
        sections.append((b'.pdata', pdata_rva, pdata_raw, 0x40000040))
    nsec = len(sections)
    opt_size = 0xE0 if bits == 32 else 0xF0
    headers = _align(0x40 + 4 + 20 + opt_size + 40 * nsec, fa)
    dos = b'MZ' + b'\0' * 58 + struct.pack('<I', 0x40)
    machine = 0x14C if bits == 32 else 0x8664
    chars = 0x0102 if bits == 32 else 0x0022
    if exports:
        chars |= 0x2000
    coff = struct.pack('<HHIIIHH', machine, nsec, 0, 0, 0, opt_size, chars)
    size_of_image = sections[-1][1] + _align(max(len(sections[-1][2]), 1), sa)
    entry = resolve(prog.functions[0]) - image_base
    if bits == 32:
        opt = struct.pack('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII', 0x10B, 14, 0, _align(len(text), fa), 0, 0, entry, text_rva,
                          rdata_rva, image_base, sa, fa, 6, 0, 0, 0, 6, 0, 0, size_of_image, headers, 0, 2, 0x8140,
                          0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        opt = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20B, 14, 0, _align(len(text), fa), 0, 0, entry, text_rva,
                          image_base, sa, fa, 6, 0, 0, 0, 6, 0, 0, size_of_image, headers, 0, 2, 0x8160, 0x100000,
                          0x1000, 0x100000, 0x1000, 0, 16)
    dirs = [(0, 0)] * 16
    dirs[0] = export_dir
    dirs[1] = import_dir
    dirs[12] = iat_dir
    if use_pdata:
        dirs[3] = (pdata_rva, len(pdata_raw))
    opt += b''.join(struct.pack('<II', a, b) for a, b in dirs)
    sh = b''
    raw_ptr = headers
    body = b''
    for name, rva, content, ch in sections:
        raw = content + b'\0' * (-len(content) % fa)
        sh += struct.pack('<8sIIIIIIHHI', name, max(len(content), 1), rva, len(raw), raw_ptr if raw else 0, 0, 0, 0, 0, ch)
        body += raw
        raw_ptr += len(raw)
    head = dos + b'PE\0\0' + coff + opt + sh
    head += b'\0' * (headers - len(head))
    return head + body


def build_elf(prog: Program, sections_table: bool = True, symtab: bool = True, zero_align: str = ''):
    bits = prog.bits
    base = 0x8048000 if bits == 32 else 0x400000
    is64 = bits == 64
    ehsize = 64 if is64 else 52
    phsize = 56 if is64 else 32
    nph = 3
    text_off = _align(ehsize + phsize * nph, 16)
    code_size = prog.code.here()
    # the file is packed; the segments get their own pages with the same offset in the page
    rodata_off = _align(text_off + code_size, 16)
    rodata_size = prog.rdata.here()
    data_off = _align(rodata_off + max(rodata_size, 1), 16)
    data_size = prog.data.here()
    text_va = base + text_off
    rodata_va = base + 0x1000 + _align(rodata_off, 0x1000) + (rodata_off & 0xFFF)
    data_va = base + 0x2000 + _align(data_off, 0x1000) + (data_off & 0xFFF)

    def resolve(label):
        if label.startswith('iat'):
            label = 'got' + label[3:]
        if label in prog.code.labels:
            return text_va + prog.code.labels[label]
        if label in prog.rdata.labels:
            return rodata_va + prog.rdata.labels[label]
        if label in prog.data.labels:
            return data_va + prog.data.labels[label]
        raise KeyError(label)

    text = prog.code.assemble(text_va, resolve)
    rodata = prog.rdata.assemble(rodata_va, resolve)
    data = prog.data.assemble(data_va, resolve)
    body = bytearray(data_off + len(data))
    body[text_off:text_off + len(text)] = text
    body[rodata_off:rodata_off + len(rodata)] = rodata
    body[data_off:data_off + len(data)] = data
    # string table, symbol table, section header string table
    shstr = b'\0.text\0.rodata\0.data\0.symtab\0.strtab\0.shstrtab\0'

    def sname(n):
        return shstr.index(n + b'\0')

    strtab = b'\0'
    syms = []
    if symtab:
        for f in prog.symbols:
            off = len(strtab)
            strtab += f.encode() + b'\0'
            syms.append((off, resolve(f), 0x12 if f in prog.exports or f == prog.functions[0] else 0x02))
    symtab_raw = b''
    if is64:
        symtab_raw += b'\0' * 24
        for off, value, info in syms:
            symtab_raw += struct.pack('<IBBHQQ', off, info, 0, 1, value, 16)
    else:
        symtab_raw += b'\0' * 16
        for off, value, info in syms:
            symtab_raw += struct.pack('<IIIBBH', off, value, 16, info, 0, 1)
    extra_off = len(body)
    body += symtab_raw
    strtab_off = len(body)
    body += strtab
    shstr_off = len(body)
    body += shstr
    shoff = _align(len(body), 8)
    body += b'\0' * (shoff - len(body))
    ta = 0 if zero_align == 'section' else 16
    shdrs = []
    # name, type, flags, addr, offset, size, link, info, align, entsize
    shdrs.append((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    shdrs.append((sname(b'.text'), 1, 6, text_va, text_off, len(text), 0, 0, ta, 0))
    shdrs.append((sname(b'.rodata'), 1, 2, rodata_va, rodata_off, len(rodata), 0, 0, 4, 0))
    shdrs.append((sname(b'.data'), 1, 3, data_va, data_off, len(data), 0, 0, 4, 0))
    nsyms = len(symtab_raw) // (24 if is64 else 16)
    if symtab:
        shdrs.append((sname(b'.symtab'), 2, 0, 0, extra_off, len(symtab_raw), 5, 1, 8 if is64 else 4, 24 if is64 else 16))
        shdrs.append((sname(b'.strtab'), 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0))
    shdrs.append((sname(b'.shstrtab'), 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))
    _ = nsyms
    for h in shdrs:
        if is64:
            body += struct.pack('<IIQQQQIIQQ', *h)
        else:
            body += struct.pack('<IIIIIIIIII', *h)
    shnum = len(shdrs) if sections_table else 0
    if not sections_table:
        shoff = 0
    pa = 0 if zero_align == 'segment' else 0x1000
    phdrs = [
        (1, 5, 0, base, base, text_off + len(text), text_off + len(text), pa),
        (1, 4, rodata_off, rodata_va, rodata_va, len(rodata), len(rodata), 0x1000),
        (1, 6, data_off, data_va, data_va, len(data), len(data) + 0x40, 0x1000),
    ]
    entry = resolve(prog.functions[0])
    if is64:
        eh = b'\x7fELF\x02\x01\x01' + b'\0' * 9 + struct.pack('<HHIQQQIHHHHHH', 2, 0x3E, 1, entry, ehsize, shoff, 0,
                                                              ehsize, phsize, nph, 64, shnum, len(shdrs) - 1 if shnum else 0)
        ph = b''.join(struct.pack('<IIQQQQQQ', t, f, o, v, p, fs, ms, a) for t, f, o, v, p, fs, ms, a in phdrs)
    else:
        eh = b'\x7fELF\x01\x01\x01' + b'\0' * 9 + struct.pack('<HHIIIIIHHHHHH', 2, 3, 1, entry, ehsize, shoff, 0,
                                                              ehsize, phsize, nph, 40, shnum, len(shdrs) - 1 if shnum else 0)
        ph = b''.join(struct.pack('<IIIIIIII', t, o, v, p, fs, ms, f, a) for t, f, o, v, p, fs, ms, a in phdrs)
    body[:len(eh)] = eh
    body[ehsize:ehsize + len(ph)] = ph
    return bytes(body)


FEATURES = ['imports', 'regcall', 'switch', 'tailcall', 'pushret', 'junk', 'exports']


def program(seed: int, bits: int, nfunc: int | None = None, features=None) -> Program:
    rng = random.Random(seed)
    if features is None:
        features = {f for f in FEATURES if rng.random() < 0.6}
    if nfunc is None:
        nfunc = rng.randint(1, 12)
    p = Program(rng, bits, nfunc, set(features))
    p.build()
    return p


def corpus(count: int = 60, start: int = 0):
    """Yields (name, data) for PE32, PE32+, ELF32 and ELF64 files of many random programs."""
    for seed in range(start, start + count):
        for bits in (32, 64):
            prog = program(seed * 2 + (bits == 64), bits)
            yield F'pe{bits}_{seed}', build_pe(prog)
            prog = program(seed * 2 + (bits == 64), bits)
            kind = seed % 7
            if kind == 5:
                yield F'elf{bits}_{seed}_nosections', build_elf(prog, sections_table=False)
            elif kind == 6:
                yield F'elf{bits}_{seed}_nosym', build_elf(prog, symtab=False)
            else:
                yield F'elf{bits}_{seed}', build_elf(prog)


# -------------------------------------------------------------------------------------------
# small real executables that exist on this machine


def _personal(data: bytes) -> bool:
    import os
    for key in ('USERNAME', 'COMPUTERNAME', 'USERDOMAIN'):
        value = os.environ.get(key, '')
        if len(value) < 3:
            continue
        low = data.lower()
        for enc in (value.lower().encode('latin1', 'replace'), value.lower().encode('utf-16le')):
            if enc in low:
                return True
    return False


def real_inputs(limit_system: int = 12):
    """Yields (name, data) for small benign executables from the Go test data and Windows."""
    import base64
    import os
    from pathlib import Path
    go = Path(r'C:\Program Files\Go\src\debug')
    names = []
    for sub, pattern in [('elf', '*'), ('pe', '*'), ('macho', '*.base64')]:
        folder = go / sub / 'testdata'
        if folder.is_dir():
            names.extend(sorted(p for p in folder.glob(pattern) if p.is_file()))
    for path in names:
        if path.suffix in ('.c', '.gz') or path.name.endswith('.so_') and False:
            continue
        data = path.read_bytes()
        if path.suffix == '.base64':
            data = base64.b64decode(data)
        if not (data[:2] == b'MZ' or data[:4] == b'\x7fELF' or data[:4] in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe')):
            continue
        if _personal(data):
            continue
        yield F'go_{path.parent.parent.name}_{path.stem}', data
    system = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32'
    count = 0
    for path in sorted(system.glob('*.exe')):
        if count >= limit_system:
            break
        try:
            size = path.stat().st_size
            if not 4000 < size < 40000:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if data[:2] != b'MZ' or _personal(data):
            continue
        count += 1
        yield F'win_{path.stem.lower()}', data


# -------------------------------------------------------------------------------------------
# inputs that reproduce defects of smda (see temp/bugs/smda.md)


def _sections(pe: bytearray):
    pe_off = struct.unpack_from('<I', pe, 0x3c)[0]
    nsec = struct.unpack_from('<H', pe, pe_off + 6)[0]
    opt = struct.unpack_from('<H', pe, pe_off + 20)[0]
    out = []
    for k in range(nsec):
        sh = pe_off + 24 + opt + 40 * k
        out.append((sh,) + struct.unpack_from('<IIII', pe, sh + 8))
    return out


def bug_inputs():
    # FF 25 in the last two bytes of the image of a 32-bit PE: struct.error in
    # resolvePointerReference
    pe = bytearray(build_pe(program(3000, 32, 3, set())))
    sh, vsize, va, rsize, rptr = _sections(pe)[-1]
    pe[rptr + rsize - 2:rptr + rsize] = b'\xFF\x25'
    struct.pack_into('<I', pe, sh + 8, rsize)
    yield 'bug_ff25_at_end', bytes(pe)
    # an explicit jump table whose entries are valid up to the end of the image: TypeError in
    # _resolveExplicitTable
    pe = bytearray(build_pe(program(3003, 32, 1, set())))
    secs = _sections(pe)
    sh, vsize, va, rsize, rptr = secs[-1]
    struct.pack_into('<I', pe, sh + 8, rsize)
    end_va = 0x400000 + va + rsize
    for k in range(4):
        struct.pack_into('<I', pe, rptr + rsize - 16 + 4 * k, 0x401000)
    tptr = secs[0][4]
    code = b'\x55\x8B\xEC\x83\xF8\x7F\x77\x07\xFF\x24\x85' + struct.pack('<I', end_va - 16) + b'\x5D\xC3'
    pe[tptr:tptr + len(code)] = code
    yield 'bug_table_at_end', bytes(pe)
    # a register call whose value is read from the last three bytes of the image: struct.error
    # in IndirectCallAnalyzer.getDword
    pe = bytearray(build_pe(program(3004, 32, 1, set())))
    secs = _sections(pe)
    sh, vsize, va, rsize, rptr = secs[-1]
    struct.pack_into('<I', pe, sh + 8, rsize)
    end_va = 0x400000 + va + rsize
    tptr = secs[0][4]
    code = b'\x55\x8B\xEC\xA1' + struct.pack('<I', end_va - 3) + b'\xFF\xD0\x5D\xC3'
    pe[tptr:tptr + len(code)] = code
    yield 'bug_getdword_at_end', bytes(pe)
    # a zero alignment of an executable section or of a readable segment: ZeroDivisionError
    yield 'bug_zero_section_align', build_elf(program(3002, 32, 3, set()), zero_align='section')
    yield 'bug_zero_segment_align', build_elf(program(3005, 64, 3, set()), zero_align='segment')
