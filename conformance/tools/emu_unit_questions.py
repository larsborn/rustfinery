"""
Questions for `ask.py` about the units `vstack` and `vcall`: shellcode blobs and small PE and ELF
files that are built here byte by byte (stack strings, push strings, XOR decoders, loops, calls,
string instructions, FPU tricks), with all options and error paths.

usage: emu_unit_questions.py > questions.jsonl
"""
from __future__ import annotations

import json
import random
import struct
import sys


def q(unit, argv, data: bytes, meta=None):
    d = {'unit': unit, 'argv': argv, 'input': 'h:' + data.hex()}
    if meta:
        d['meta'] = meta
    print(json.dumps(d))


# -------------------------------------------------------------------------------------------
# shellcode builders


def stack_string32(s: bytes, reg='esp', base=-0x40, zero=True):
    code = b''
    for k, c in enumerate(s + (b'\0' if zero else b'')):
        off = (base + k) & 0xFF
        if reg == 'esp':
            code += b'\xc6\x44\x24' + bytes([off, c])
        else:
            code += b'\xc6\x45' + bytes([off, c])
    return code


def stack_string64(s: bytes, base=0x20):
    code = b'\x48\x83\xec\x48'
    for k, c in enumerate(s + b'\0'):
        code += b'\xc6\x44\x24' + bytes([(base + k) & 0xFF, c])
    return code + b'\x48\x83\xc4\x48'


def push_string32(s: bytes):
    s = s + b'\0' * (-len(s) % 4)
    code = b'\x31\xc0\x50'
    for k in range(len(s) - 4, -1, -4):
        code += b'\x68' + s[k:k + 4]
    return code + b'\x89\xe6'


def xor_decoder32(payload: bytes, key: int):
    enc = bytes(b ^ key for b in payload)
    n = len(enc)
    # jmp call; dec: pop esi; xor ecx,ecx; mov cl,n; l: xor byte [esi],key; inc esi; loop l; jmp end
    body = b'\x5e\x31\xc9\xb1' + bytes([n]) + b'\x80\x36' + bytes([key]) + b'\x46\xe2\xfa'
    body += b'\xeb' + bytes([5 + n])
    call = b'\xe8' + struct.pack('<i', -(len(body) + 5))
    return b'\xeb' + bytes([len(body)]) + body + call + enc + b'\x90' * 4


def xor_decoder64(payload: bytes, key: int):
    enc = bytes(b ^ key for b in payload)
    n = len(enc)
    # lea rsi,[rip+X]; xor ecx,ecx; mov cl,n; l: xor byte [rsi],key; inc rsi; loop l
    body = b'\x31\xc9\xb1' + bytes([n]) + b'\x80\x36' + bytes([key]) + b'\x48\xff\xc6\xe2\xf8'
    body += b'\xeb' + bytes([n])
    lea = b'\x48\x8d\x35' + struct.pack('<i', len(body))
    return lea + body + enc + b'\x90' * 4


def add_loop32(payload: bytes, delta: int):
    enc = bytes((b - delta) & 0xFF for b in payload)
    n = len(enc)
    body = b'\x5e\x31\xc9\xb1' + bytes([n]) + b'\x80\x06' + bytes([delta]) + b'\x46\xe2\xfa'
    body += b'\xeb' + bytes([5 + n])
    call = b'\xe8' + struct.pack('<i', -(len(body) + 5))
    return b'\xeb' + bytes([len(body)]) + body + call + enc + b'\x90' * 4


def rol_loop32(payload: bytes):
    enc = bytes(((b >> 3) | (b << 5)) & 0xFF for b in payload)
    n = len(enc)
    body = b'\x5e\x31\xc9\xb1' + bytes([n]) + b'\xc0\x06\x03' + b'\x46\xe2\xfa'
    body += b'\xeb' + bytes([5 + n])
    call = b'\xe8' + struct.pack('<i', -(len(body) + 5))
    return b'\xeb' + bytes([len(body)]) + body + call + enc + b'\x90' * 4


def fnstenv_decoder32(payload: bytes, key: int):
    enc = bytes(b ^ key for b in payload)
    n = len(enc)
    # fldz; fnstenv [esp-0xc]; pop ebx; -> ebx = address of fldz
    head = b'\xd9\xee\xd9\x74\x24\xf4\x5b'
    # lea esi,[ebx+disp]; xor ecx,ecx; mov cl,n; l: xor byte [esi],key; inc esi; loop l
    body = b'\x31\xc9\xb1' + bytes([n]) + b'\x80\x36' + bytes([key]) + b'\x46\xe2\xfa'
    disp = len(head) + 3 + len(body)
    return head + b'\x8d\x73' + bytes([disp]) + body + enc + b'\x90' * 4


def call_writer32(s: bytes):
    # call f; jmp end; f: push ebp; mov ebp,esp; <stack string at ebp-0x40>; leave; ret
    f = b'\x55\x89\xe5' + stack_string32(s, 'ebp', -0x40) + b'\xc9\xc3'
    return b'\xe8\x02\x00\x00\x00\xeb' + bytes([len(f)]) + f + b'\x90'


def rep_movs32(s: bytes):
    # call next; next: pop esi; add esi, X; lea edi,[esp-0x80]; mov ecx,n; rep movsb; jmp over; data
    n = len(s)
    code = b'\xe8\x00\x00\x00\x00\x5e'
    rest = b'\x83\xc6\x00' + b'\x8d\x7c\x24\x80' + b'\xb9' + struct.pack('<I', n) + b'\xf3\xa4' + b'\xeb' + bytes([n])
    disp = len(rest)
    rest = b'\x83\xc6' + bytes([disp]) + rest[3:]
    return code + rest + s + b'\x90'


def rep_stos32(n: int, value: int):
    return b'\x8d\x7c\x24\x80\xb0' + bytes([value]) + b'\xb9' + struct.pack('<I', n) + b'\xf3\xaa\x90'


def mov_dword_string32(s: bytes):
    s = s + b'\0' * (-len(s) % 4)
    code = b'\x55\x89\xe5\x83\xec\x40'
    for k in range(0, len(s), 4):
        code += b'\xc7\x45' + bytes([(-0x40 + k) & 0xFF]) + s[k:k + 4]
    return code + b'\xc9'


def sse_string32(s: bytes):
    s = (s + b'\0' * 16)[:16]
    # movups xmm0,[esi+..] via call/pop; movups [esp-0x40], xmm0
    code = b'\xe8\x00\x00\x00\x00\x5e'
    rest = b'\x0f\x10\x46\x0c' + b'\x0f\x11\x44\x24\xc0' + b'\xeb\x10'
    return code + rest + s + b'\x90'


def api_free_loop32(s: bytes):
    # computes a string by incrementing: start from s-1 and add 1 per byte on the stack
    code = b'\x8d\x7c\x24\xc0'
    for k, c in enumerate(s):
        code += b'\xc6\x47' + bytes([k, (c - 1) & 0xFF])
    code += b'\x31\xc9\xb1' + bytes([len(s)]) + b'\xfe\x07\x47\xe2\xfb'
    return code + b'\x90'


# -------------------------------------------------------------------------------------------
# executables


def pe32(code: bytes, bits=32, exports=(), imports=(), data_section=b'', reloc=False):
    """A minimal PE with .text at RVA 0x1000; optional exports and imports in .rdata."""
    image_base = 0x400000 if bits == 32 else 0x140000000
    file_align = 0x200
    sect_align = 0x1000
    text_raw = code + b'\0' * (-len(code) % file_align)
    sections = [(b'.text', 0x1000, text_raw, len(code), 0x60000020)]
    rdata = bytearray()
    export_dir = (0, 0)
    import_dir = (0, 0)
    rdata_rva = 0x2000
    if exports:
        # export directory
        names = [n.encode() + b'\0' for n, _ in exports]
        ed_off = len(rdata)
        rdata += b'\0' * 40
        eat_off = len(rdata)
        for _, rva in exports:
            rdata += struct.pack('<I', rva)
        npt_off = len(rdata)
        rdata += b'\0' * (4 * len(exports))
        not_off = len(rdata)
        for k in range(len(exports)):
            rdata += struct.pack('<H', k)
        dll_off = len(rdata)
        rdata += b'test.dll\0'
        name_offs = []
        for n in names:
            name_offs.append(len(rdata))
            rdata += n
        struct.pack_into('<IIHHIIIIIII', rdata, ed_off, 0, 0, 0, 0, rdata_rva + dll_off, 1, len(exports), len(exports),
                         rdata_rva + eat_off, rdata_rva + npt_off, rdata_rva + not_off)
        for k, off in enumerate(name_offs):
            struct.pack_into('<I', rdata, npt_off + 4 * k, rdata_rva + off)
        export_dir = (rdata_rva + ed_off, len(rdata) - ed_off)
    if imports:
        while len(rdata) % 8:
            rdata += b'\0'
        ptr = 8 if bits == 64 else 4
        desc_off = len(rdata)
        rdata += b'\0' * 40
        ilt_off = len(rdata)
        rdata += b'\0' * (ptr * (len(imports) + 1))
        iat_off = len(rdata)
        rdata += b'\0' * (ptr * (len(imports) + 1))
        dll_off = len(rdata)
        rdata += b'kernel32.dll\0'
        hint_offs = []
        for name in imports:
            while len(rdata) % 2:
                rdata += b'\0'
            hint_offs.append(len(rdata))
            rdata += b'\0\0' + name.encode() + b'\0'
        fmt = '<Q' if ptr == 8 else '<I'
        for k, off in enumerate(hint_offs):
            struct.pack_into(fmt, rdata, ilt_off + ptr * k, rdata_rva + off)
            struct.pack_into(fmt, rdata, iat_off + ptr * k, rdata_rva + off)
        struct.pack_into('<IIIII', rdata, desc_off, rdata_rva + ilt_off, 0, 0, rdata_rva + dll_off, rdata_rva + iat_off)
        import_dir = (rdata_rva + desc_off, 40)
    if rdata:
        raw = bytes(rdata) + b'\0' * (-len(rdata) % file_align)
        sections.append((b'.rdata', rdata_rva, raw, len(rdata), 0x40000040))
    if data_section:
        raw = data_section + b'\0' * (-len(data_section) % file_align)
        sections.append((b'.data', 0x3000, raw, len(data_section), 0xC0000040))
    nsec = len(sections)
    opt_size = 0xE0 if bits == 32 else 0xF0
    headers_size = 0x40 + 4 + 20 + opt_size + 40 * nsec
    size_of_headers = (headers_size + file_align - 1) // file_align * file_align
    dos = b'MZ' + b'\0' * 58 + struct.pack('<I', 0x40)
    machine = 0x14C if bits == 32 else 0x8664
    chars = 0x0102 if bits == 32 else 0x0022
    coff = struct.pack('<HHIIIHH', machine, nsec, 0, 0, 0, opt_size, chars)
    size_of_image = 0x1000 + 0x1000 * nsec
    entry = 0x1000
    if bits == 32:
        opt = struct.pack('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII', 0x10B, 14, 0, len(text_raw), 0, 0, entry, 0x1000, 0x2000,
                          image_base, sect_align, file_align, 6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers, 0, 2,
                          0x8140 if not reloc else 0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        opt = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20B, 14, 0, len(text_raw), 0, 0, entry, 0x1000,
                          image_base, sect_align, file_align, 6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers, 0, 2,
                          0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = [(0, 0)] * 16
    dirs[0] = export_dir
    dirs[1] = import_dir
    opt += b''.join(struct.pack('<II', a, b) for a, b in dirs)
    sect_headers = b''
    raw_ptr = size_of_headers
    body = b''
    for name, rva, raw, vsize, ch in sections:
        sect_headers += struct.pack('<8sIIIIIIHHI', name, vsize, rva, len(raw), raw_ptr, 0, 0, 0, 0, ch)
        body += raw
        raw_ptr += len(raw)
    head = dos + b'PE\0\0' + coff + opt + sect_headers
    head += b'\0' * (size_of_headers - len(head))
    return head + body


def elf(code: bytes, bits=32):
    base = 0x8048000 if bits == 32 else 0x400000
    if bits == 32:
        ehsize, phsize = 52, 32
        entry = base + ehsize + phsize
        eh = b'\x7fELF\x01\x01\x01' + b'\0' * 9 + struct.pack('<HHIIIIIHHHHHH', 2, 3, 1, entry, ehsize, 0, 0, ehsize, phsize, 1, 40, 0, 0)
        total = ehsize + phsize + len(code)
        ph = struct.pack('<IIIIIIII', 1, 0, base, base, total, total, 7, 0x1000)
    else:
        ehsize, phsize = 64, 56
        entry = base + ehsize + phsize
        eh = b'\x7fELF\x02\x01\x01' + b'\0' * 9 + struct.pack('<HHIQQQIHHHHHH', 2, 0x3E, 1, entry, ehsize, 0, 0, ehsize, phsize, 1, 64, 0, 0)
        total = ehsize + phsize + len(code)
        ph = struct.pack('<IIQQQQQQ', 1, 7, 0, base, base, total, total, 0x1000)
    return eh + ph + code


# -------------------------------------------------------------------------------------------


def vstack_questions(rng: random.Random):
    words = [b'calc.exe', b'kernel32.dll', b'http://test.example.com/a', b'LoadLibraryA', b'harmless',
             b'GetProcAddress', b'cmd.exe /c echo', b'refinery', b'0123456789ABCDEF', b'hi']
    blobs32 = []
    for w in words:
        blobs32.append(stack_string32(w))
        blobs32.append(stack_string32(w, 'ebp', -0x30) )
        blobs32.append(push_string32(w))
        blobs32.append(xor_decoder32(w + b'\0', rng.randint(1, 255)))
        blobs32.append(add_loop32(w, rng.randint(1, 100)))
        blobs32.append(rol_loop32(w))
        blobs32.append(fnstenv_decoder32(w + b'\0', rng.randint(1, 255)))
        blobs32.append(call_writer32(w))
        blobs32.append(rep_movs32(w))
        blobs32.append(mov_dword_string32(w))
        blobs32.append(sse_string32(w))
        blobs32.append(api_free_loop32(w))
    blobs32.append(rep_stos32(40, 0x41))
    blobs64 = []
    for w in words:
        blobs64.append(stack_string64(w))
        blobs64.append(xor_decoder64(w + b'\0', rng.randint(1, 255)))
    for b in blobs32:
        q('vstack', [], b)
    for b in blobs64:
        q('vstack', ['-a', 'x64'], b)
    options = [
        ['-p', '1:'], ['-p', '3:10'], ['-n', '2:'], ['-n', '1:1'], ['-w', '10'], ['-w', '200:100:10'], ['-w', '3'],
        ['-c'], ['-C'], ['-CC'], ['-S', '0x20000'], ['-S', '0x2000'], ['-B', '0x2000'], ['-V', '3'], ['-V', '0'],
        ['-W'], ['-X'], ['-Y'], ['-Z'], ['-E'], ['-t', '5'], ['-t', '1'], ['-t', '40'], ['-b', '0x400000'],
        ['-b', '0x10000'], ['-I'], ['-M'], ['-A'], ['-v'], ['-vv'], ['-WXYZE'], ['-p', '1:', '-n', '1:'], ['--uc'],
        ['-e', 'unicorn'], ['-w', '5:10'], ['--se', '--ic'], ['-u', 'eax'], ['-u', 'foo'], ['-r'], ['-w', '0'],
        ['-p', '5:2'], ['-n', '3:1'], ['0'], ['0:10'], ['0::5'], ['2'], ['0x0'], ['0', '0'], ['5:3:2'],
    ]
    for opt in options:
        for b in rng.sample(blobs32, 6):
            q('vstack', opt, b)
        for b in rng.sample(blobs64, 2):
            q('vstack', opt + ['-a', 'x64'], b)
    # registers from meta variables
    for b in rng.sample(blobs32, 4):
        q('vstack', ['-r'], b, {'eax': {'i': '8192'}, 'ebx': {'b': 'h:414243444546'}, 'esi': {'s': 'hello'}, 'foo': {'i': '1'}})
        q('vstack', ['-r', '-u', 'eax'], b, {'eax': {'i': '305419896'}})
        q('vstack', ['-u', 'ax'], b, {'ecx': {'i': '7'}})
        q('vstack', ['-r'], b, {'al': {'i': '1'}, 'xmm0': {'i': '5'}, 'eflags': {'i': '0'}})
        q('vstack', ['-r'], b, {'rax': {'i': '1'}})
    # a decoder that reads its key from a register
    code = b'\x8d\x7c\x24\xc0' + b''.join(b'\xc6\x47' + bytes([k, c ^ 0x55]) for k, c in enumerate(b'keyed text')) + \
        b'\x31\xc9\xb1\x0a\x30\x07\x47\xe2\xfb\x90'
    q('vstack', ['-r'], code, {'eax': {'i': '85'}})
    q('vstack', [], code)
    # odd inputs
    for b in [b'', b'\x90', b'\xcc', b'\x0f\x0b', b'\xf4', b'\xc3', b'\xe9\x00\x00\x00\x10', b'\xff\xe0',
              b'\x00' * 32, b'\xeb\xfe', b'\xa1\x00\x00\x00\x00', b'\xc7\x05\x00\x00\x50\x00AAAA', b'\x8b\x00' * 3,
              b'\x31\xc0\x40' * 50, b'\x0f\x31', bytes(range(256))]:
        q('vstack', [], b)
        q('vstack', ['-a', 'x64'], b)
    # executables
    code = stack_string32(b'pe stack string') + xor_decoder32(b'decoded in a section', 0x21) + b'\xc3'
    pe = pe32(code)
    q('vstack', [], pe)
    q('vstack', ['-Y'], pe)
    q('vstack', ['0x401000'], pe)
    q('vstack', ['0x401000:0x401010'], pe)
    q('vstack', ['entry'], pe)
    q('vstack', ['-b', '0x10000000'], pe)
    q('vstack', ['nosuchsymbol'], pe)
    pe = pe32(stack_string64(b'pe64 stack string') + b'\xc3', bits=64)
    q('vstack', [], pe)
    q('vstack', ['-Y', '-p', '1:'], pe)
    ex = pe32(b'\x90' * 0x20 + stack_string32(b'exported') + b'\xc3' + stack_string32(b'second') + b'\xc3',
              exports=[('first', 0x1020), ('second', 0x1020 + len(stack_string32(b'exported')) + 1)])
    for a in ['first', 'second', 'FIRST', 'sub_401020', '0x401020', 'entry', 'third']:
        q('vstack', [a], ex)
    imp = pe32(b'\xff\x15\x00\x30\x40\x00' + stack_string32(b'after api') + b'\xc3', imports=['IsDebuggerPresent', 'Sleep'])
    q('vstack', [], imp)
    q('vstack', ['-A', '-v'], imp)
    imp64 = pe32(b'\xff\x15\xfa\x0f\x00\x00' + stack_string64(b'after api 64') + b'\xc3', bits=64, imports=['Sleep'])
    q('vstack', [], imp64)
    e = elf(stack_string32(b'elf stack string') + b'\xc3')
    q('vstack', [], e)
    q('vstack', ['-Y'], e)
    e = elf(stack_string64(b'elf64 stack string') + b'\xc3', 64)
    q('vstack', [], e)
    # broken executables
    q('vstack', [], pe[:0x100])
    q('vstack', [], b'MZ' + b'\0' * 100)
    q('vstack', [], b'\x7fELF' + b'\0' * 60)


def vcall_questions(rng: random.Random):
    # strlen(char *s): stdcall
    strlen32 = b'\x8b\x54\x24\x04\x31\xc0\x80\x3c\x02\x00\x74\x03\x40\xeb\xf7\xc2\x04\x00'
    # xor buffer(buf, len, key): cdecl
    xorbuf32 = b'\x8b\x54\x24\x04\x8b\x4c\x24\x08\x8a\x44\x24\x0c\xe3\x06\x30\x02\x42\x49\xeb\xf6\x31\xc0\xc3'
    # add(a, b): fastcall ecx+edx
    add32 = b'\x8d\x04\x11\xc3'
    # thiscall: return [ecx]
    this32 = b'\x8b\x01\xc3'
    # decrypt string: returns pointer to static buffer after xoring 8 bytes with key arg
    dec = b'\xe8\x00\x00\x00\x00\x58\x83\xc0\x1a\x8a\x4c\x24\x04\x31\xd2\x30\x0c\x10\x42\x83\xfa\x08\x75\xf7\xc2\x04\x00\x90' + \
        bytes(c ^ 7 for c in b'secret!\0')
    # x64: rcx = buf, rdx = len -> sum of bytes
    sum64 = b'\x31\xc0\x48\x85\xd2\x74\x0b\x0f\xb6\x09\x01\xc8\x48\xff\xc1\x48\xff\xca\xeb\xf0\xc3'
    sum64 = b'\x31\xc0\x48\x85\xd2\x74\x0e\x44\x0f\xb6\x01\x44\x01\xc0\x48\xff\xc1\x48\xff\xca\xeb\xed\xc3'
    # write 0x11223344 to *arg and return 1
    out32 = b'\x8b\x44\x24\x04\xc7\x00\x44\x33\x22\x11\xb8\x01\x00\x00\x00\xc2\x04\x00'
    qs = [
        (strlen32, ['0', 's=t:hello', '-p', 'n=R']),
        (strlen32, ['0', 't:hello world', '-p', 'n=R:#i']),
        (strlen32, ['0', 's=t:abc', '-o', 'R']),
        (strlen32, ['0', 's=t:abc', '.s', '-p', 'n=R']),
        (xorbuf32, ['0', '-c', 'cdecl', '@b=H:414243', '.b', '0x20', '-o', '[b]']),
        (xorbuf32, ['0', '-c', 'cdecl', '@b=H:414243:3', '3', '0x20']),
        (xorbuf32, ['0', '-c', 'cdecl', 'b=H:414243', '3', '0x20', '-o', '[b]']),
        (xorbuf32, ['0', '-c', 'cdecl', 'b=H:414243', '3', '0x20', '-o', '[b]:2']),
        (xorbuf32, ['0', '-c', 'cdecl', 'b=H:41424344', '.b', '0x20', '-o', '[b]:#I']),
        (xorbuf32, ['0', '-c', 'cdecl', 'b=H:41424344', '.b', '0x20', '-o', '[b]:#2H']),
        (add32, ['0', '-c', 'fastcall', '5', '7', '-p', 'r=R']),
        (add32, ['0', '-c', 'fastcall', '0xffffffff', '2', '-p', 'r=R']),
        (this32, ['0', '-c', 'thiscall', '@H:78563412', '-p', 'r=R']),
        (this32, ['0', '-c', 'thiscall', 'x=@5', '-p', 'r=R', '-p', 'p=x']),
        (dec, ['0', '7', '-p', 'text=[R]:#a']),
        (dec, ['0', '7', '-o', '[R]:#a']),
        (dec, ['0', '7', '-o', '[R]:8']),
        (dec, ['0', '7', '-o', '[R]:#8s']),
        (dec, ['0', '7', '-p', 'p=R', '-p', 'v=[p]:#a']),
        (dec, ['0', '7', '-p', 'p=R', '-o', '[p]:#a']),
        (out32, ['0', 'o=[4]', '-p', 'v=[o]:#I', '-p', 'r=R']),
        (out32, ['0', '@o=[#I]', '-p', 'r=R']),
        (out32, ['0', '@o=[#I]:#I', '-p', 'r=R']),
        (out32, ['0', '@o=[#I]:4', '-p', 'r=R']),
        (out32, ['0', '@o=[4]:#2H']),
        (out32, ['0', 'o=[#p]', '-o', '[o]']),
        (out32, ['0', '@o=@[4]', '-p', 'r=R']),
        (strlen32, ['0', 's=@@t:hi', '-p', 'n=R']),
        (strlen32, ['0', 's=t:hello', '-t', '5', '-p', 'n=R']),
        (strlen32, ['0', 's=t:hello', '-t', '100', '-p', 'n=R']),
        (strlen32, ['0', 's=t:hello', '-m', '4', '-p', 'n=R']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=R', '-p', 'b=R:4']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=R:#B']),
        (strlen32, ['0', 's=t:hello', '-p', 'x=0x1234:#H']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]:#5s']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]:#a']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]:#u']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]:#g']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]:#k']),
        (strlen32, ['0', 's=u:hello', '-p', 'c=[s]:#w']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[[s]]']),
        (strlen32, ['0', 's=t:hello', '-o', 'n']),
        (strlen32, ['0', 's=t:hello', '-o', 's']),
        (strlen32, ['0', 's=t:hello', '-o', '[s]:#BB']),
        (strlen32, ['0x0', 't:hello', '-b', '0x10000', '-p', 'n=R']),
        (strlen32, ['0x10000', 't:hello', '-b', '0x10000', '-p', 'n=R']),
        (strlen32, ['sub_0', 't:hello', '-p', 'n=R']),
        (sum64, ['0', '-a', 'x64', 'b=H:010203', '.b', '-p', 's=R']),
        (sum64, ['0', '-a', 'x64', 'b=H:ff', '1', '-p', 's=R']),
        (sum64, ['0', '-a', 'x64', 'H:0102', '2', '3', '4', '5', '6', '-p', 's=R']),
        (add32, ['0', '-c', 'stdcall', '1', '2', '-p', 'r=R']),
        (add32, ['0', '-c', 'cdecl', '1', '2', '-p', 'r=R']),
        # errors
        (strlen32, ['0', 's=t:hello', '-p', 'R=R']),
        (strlen32, ['0', 's=t:hello', '-p', 'n']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=[R']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=R:']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=R:#']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=R:#z']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=x']),
        (strlen32, ['0', 's=t:hello', '-p', 'n=[s]x']),
        (strlen32, ['0', 's=t:hello', '-p', 'a=b', '-p', 'b=a']),
        (strlen32, ['0', 's=t:hello', 'x=s:4']),
        (strlen32, ['0', '@s=5']),
        (strlen32, ['0', '[x]']),
        (strlen32, ['0', '[.x]']),
        (strlen32, ['0', 'n=5', '.n']),
        (strlen32, ['0', '[5']),
        (strlen32, ['0', '[5]x']),
        (strlen32, ['0', '[5]:']),
        (strlen32, ['0', '.']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=[s]:s']),
        (strlen32, ['0', 's=t:hello', '-p', 'c=R:s']),
        (strlen32, ['0', 'index=5']),
        (strlen32, ['0', '--se']),
        (strlen32, ['0', '--se', '--uc']),
        (strlen32, ['0', '-e', 'icicle']),
        (strlen32, ['0', '-a', 'arm32']),
        (strlen32, ['nosuchsymbol']),
        (b'\x0f\x0b', ['0', '-p', 'r=R']),
        (b'\xeb\xfe', ['0', '-t', '50', '-p', 'r=R']),
        (b'\xa1\x00\x00\x00\x00\xc3', ['0', '-p', 'r=R']),
        (b'\xb8\x00\x00\x50\x00\xff\xe0', ['0', '-t', '100', '-p', 'r=R']),
        (b'\xcc', ['0', '-p', 'r=R']),
    ]
    for code, argv in qs:
        q('vcall', argv, code)
    # executables
    pe = pe32(b'\x90' * 0x10 + strlen32 + b'\x90' + add32, exports=[('strlen', 0x1010), ('add', 0x1010 + len(strlen32) + 1)])
    for argv in (['strlen', 't:hello', '-p', 'n=R'], ['STRLEN', 't:hello', '-p', 'n=R'], ['add', '-c', 'fastcall', '3', '4', '-p', 'n=R'],
                 ['0x401010', 't:abc', '-p', 'n=R'], ['nosuch', '1'], ['entry']):
        q('vcall', argv, pe)
    e = elf(strlen32)
    q('vcall', ['0x8048054', 't:elfstring', '-p', 'n=R'], e)


def main():
    rng = random.Random(0xC0DE)
    vstack_questions(rng)
    vcall_questions(rng)


if __name__ == '__main__':
    main()


def vcall_more(rng: random.Random):
    """Randomized calls of a few small functions with all kinds of bindings."""
    strlen32 = b'\x8b\x54\x24\x04\x31\xc0\x80\x3c\x02\x00\x74\x03\x40\xeb\xf7\xc2\x04\x00'
    xorbuf32 = b'\x8b\x54\x24\x04\x8b\x4c\x24\x08\x8a\x44\x24\x0c\xe3\x06\x30\x02\x42\x49\xeb\xf6\x31\xc0\xc3'
    xorstd32 = xorbuf32[:-1] + b'\xc2\x0c\x00'
    add32 = b'\x8d\x04\x11\xc3'
    # fill(rcx=buf, rdx=len, r8b=value) -> returns buf
    fill64 = b'\x48\x89\xc8\x48\x85\xd2\x74\x0b\x44\x88\x01\x48\xff\xc1\x48\xff\xca\xeb\xf0\xc3'
    # rot13-ish: add 13 to each byte of (buf, len), stdcall, returns len
    add13 = b'\x8b\x54\x24\x04\x8b\x4c\x24\x08\x89\xc8\xe3\x07\x80\x02\x0d\x42\x49\xeb\xf7\xc2\x08\x00'
    for _ in range(40):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 24)))
        key = rng.randint(0, 255)
        form = rng.randrange(6)
        h = data.hex()
        if form == 0:
            argv = ['0', '-c', 'cdecl', F'b=H:{h}', '.b', str(key), '-o', '[b]']
        elif form == 1:
            argv = ['0', '-c', 'cdecl', F'@b=H:{h}', '.b', F'0x{key:x}', '-p', 'r=R']
        elif form == 2:
            argv = ['0', '-c', 'cdecl', F'@b=H:{h}:#B', '.b', str(key)]
        elif form == 3:
            argv = ['0', '-c', 'cdecl', F'b=H:{h}', '.b', str(key), '-p', F'v=[b]:{len(data)}']
        elif form == 4:
            argv = ['0', '-c', 'cdecl', F'b=[{len(data)}]', '.b', str(key), '-o', '[b]']
        else:
            argv = ['0', '-c', 'cdecl', F'b=@H:{h}', '4', str(key), '-p', 'p=[b]', '-o', '[[b]]:4']
        q('vcall', argv, xorbuf32)
        q('vcall', [a if a != 'cdecl' else 'stdcall' for a in argv], xorstd32)
    for _ in range(25):
        s = bytes(rng.choice(b'abcdefghijklmnopqrstuvwxyz ') for _ in range(rng.randint(0, 30)))
        form = rng.randrange(5)
        if form == 0:
            argv = ['0', F's=t:{s.decode()}', '-p', 'n=R']
        elif form == 1:
            argv = ['0', F'H:{s.hex()}00', '-o', 'R']
        elif form == 2:
            argv = ['0', F'@s=H:{s.hex()}00:#a', '-p', 'n=R:#H']
        elif form == 3:
            argv = ['0', F's=H:{s.hex()}00', '-p', 'n=R', '-p', 'c=[s]:n']
        else:
            argv = ['0', F's=H:{s.hex()}', '-m', str(rng.randint(1, 64)), '-p', 'c=[s]:#a']
        q('vcall', argv, strlen32)
    for _ in range(20):
        a, b = rng.randint(-2**31, 2**32), rng.randint(0, 2**32)
        cc = rng.choice(['fastcall', 'thiscall', 'stdcall', 'cdecl'])
        q('vcall', ['0', '-c', cc, str(a), str(b), '-p', 'r=R', '-p', 'x=R:#i', '-p', 'y=R:2'], add32)
    for _ in range(20):
        n = rng.randint(0, 40)
        v = rng.randint(0, 255)
        form = rng.randrange(3)
        if form == 0:
            argv = ['0', '-a', 'x64', F'b=[{n}]', '.b', str(v), '-o', '[b]']
        elif form == 1:
            argv = ['0', '-a', 'x64', F'@b=[{n}]', str(n), str(v), '-p', 'r=R']
        else:
            argv = ['0', '-a', 'x64', 'b=[#QQ]', '16', str(v), '-p', 'p=R', '-p', 'q=[b]:#QQ']
        q('vcall', argv, fill64)
    for _ in range(15):
        s = bytes(rng.choice(b'ABCDEFGHIJKLMNOPQRSTUVWXYZ') for _ in range(rng.randint(1, 20)))
        q('vcall', ['0', F'b=H:{s.hex()}', '.b', '-o', '[b]', '-p', 'n=R'], add13)
        q('vcall', ['0', F'@b=H:{s.hex()}:.b', '.b', '-p', 'n=R'], add13)


if __name__ == '__main__' and len(sys.argv) > 1 and sys.argv[1] == '--more':
    vcall_more(random.Random(0xCA11))
