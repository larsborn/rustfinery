# Defects in the reference found while porting `meow`

Reproductions use the oracle interpreter from `the repository root`:
`oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py meow`, or the small driver quoted
inline (it only imports `refinery` and the benign RAR writer under `temp/arc1/rar`).

## 1. RAR3 (`$RAR3$`) salt and verifier are read from the end of the file, not the header

What happens: for a RAR 1.5/3.x archive with encrypted headers (`main.is_encrypted`), `meow`
builds the hashcat mode-12500 hash from the **last 24 bytes of the whole file**:

```python
tail = bytes(view[-24:])
salt = tail[:8].hex()
crypt_data = tail[8:].hex()
yield F'$RAR3$*0*{salt}*{crypt_data}'.encode(self.codec)
```

For any archive that contains more than a trivial encrypted header, those last 24 bytes are the
tail of the last encrypted member's data, not the 8-byte key-derivation salt and the encrypted
verification block. The emitted hash therefore does not describe the key material and cannot be
verified by hashcat.

Reproduction (two archives with the *same* password and salt `0001020304050607`, differing only
in trailing member data):

    real archive salt    : 0001020304050607
    meow out (no tail)   : $RAR3$*0*bf43836457b831f2*dcead46d86969ee9f9f4e4a4339bfe1e
    meow out (with tail) : $RAR3$*0*4a672bd8c8e7dd55*58585858585858585858585858585858

The second archive appended sixteen `0x58` (`X`) bytes of member data; the `crypt` field of the
hash becomes exactly those bytes (`5858...`), and the `salt` changes even though the real
encryption salt did not. The correct mode-12500 `-hp` hash takes the salt from the first
`SALT` field after the main header and the verifier from the start of the encrypted header
stream, neither of which is at the file tail.

What should happen: read the 8-byte salt and the 16-byte verifier from the encrypted-header
region (the reference already parses RAR headers in `refinery.lib.unrar.headers`), not from
`view[-24:]`.

Where: `refinery\units\misc\meow.py:142-148` (`_hash_rar`, the `RARFMT15` branch).

Rust: matches the reference intentionally (`src/units/misc/meow.rs`, `hash_rar`, RAR15 branch);
the port reproduces the same `view[-24:]` bytes so the conformance output is byte-identical. The
Rust comment does not special-case this because the behaviour is output-compatible, not a crash.

## 2. (latent) PDF `/O`, `/U`, `/OE`, `/UE` are only read as hexadecimal string literals

What happens: `_hash_pdf` extracts these values with the regular expression
`/{key}\s*<([0-9A-Fa-f]+)>` over the serialized `/Encrypt` object
(`refinery\units\misc\meow.py:82-84`). A PDF that stores these strings as literal
`(...)` strings instead of `<hex>` would make the regex miss them and `meow` would raise
`missing required PDF encryption fields` even though the fields are present. In practice pymupdf
always re-serializes strings as `<hex>`, so the path is not reached through pymupdf and no vector
triggers it.

Rust: the port reads the values from the parsed encryption dictionary (`MObj::Str`), so it would
accept a literal-string `/O` that the reference rejects. This is a divergence only for inputs the
reference cannot actually produce via pymupdf; no recorded vector exercises it. Noted here rather
than forced to match, because matching would require re-introducing the regex limitation.
