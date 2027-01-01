# Defects in the reference found while porting `refinery.lib.ole.crypto` / `officecrypt`

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The inputs are in the
synthetic corpus `temp/office/crypt/corpus/` (built by `temp/office/crypt/mkcorpus.py`).

## 1. ECMA-376 Standard: an EncryptedPackage whose length is not 8 plus a multiple of 16 crashes

What happens: the zero padding is appended to a `memoryview`, which fails.

    $ $PY officecrypt k < temp/office/crypt/corpus/standard_pkg_unaligned.bin
    failure in officecrypt: exception of type TypeError; unsupported operand type(s) for +: 'memoryview' and 'bytes'

What should happen: the data is padded with zero bytes and decrypted, as the code intends.

Where: `refinery/lib/ole/crypto.py:480-483` (`ECMA376Standard.decrypt`). `ibuf` is the
`MemoryFile` over a `memoryview` that `OleFile.openstream` returns, so `ibuf.read()` is a
`memoryview` and `data + b'\x00' * pad` raises.

Suggested fix: `data = bytes(ibuf.read())` (or `bytearray(...)`).

Rust: matches the reference (raises, `src/ole/crypto/primitives.rs`, `standard_decrypt`).

## 2. XOR obfuscation (Excel): a password of 16 or more characters crashes after it verified

What happens: `DocumentXOR.verifypw` accepts passwords of any length, but `_create_xor_key`
indexes `_INITIAL_CODE[len(password) - 1]`, which has 15 entries.

    $ $PY officecrypt sixteen-chars-pw < temp/office/crypt/corpus/xls_xor_16chars_ok.bin
    failure in officecrypt: exception of type IndexError; list index out of range

(`_create_xor_array` would also index `obfuscation[16]` and `_PAD[15]`; an empty password
reaches `_PAD[15]` too, but the unit never passes an empty password.)

What should happen: Excel truncates passwords for XOR obfuscation to 15 characters
(MS-OFFCRYPTO 2.3.7.1/2.3.7.2: "If the password is longer than 15 characters, it is truncated"),
so the key and array should be computed from `password[:15]`; or the password should be rejected
with `InvalidKeyError` instead of an `IndexError`.

Where: `refinery/lib/ole/crypto.py:301` (`_create_xor_key`), `:313-345` (`_create_xor_array`).

Rust: matches the reference (raises `IndexError`, `src/ole/crypto/primitives.rs`,
`xor_create_key` / `xor_create_array`).

## 3. Agile encryption with AES-192 (keyBits 192) can never be decrypted

What happens: the package key is the AES-CBC decryption of `encryptedKeyValue`, which is padded
to the block size, so for a 24-byte key it has 32 bytes. The reference uses all 32 bytes as the
AES key (AES-256), and decryption fails for the right password.

    $ $PY officecrypt test123 < temp/office/crypt/corpus/agile_sha256_192.bin
    failure in officecrypt: exception of type InvalidKeyError; The file could not be decrypted with this password

What should happen: the decrypted key value is cut to `keyData.keyBits // 8` bytes (MS-OFFCRYPTO
2.3.4.13: the secret key is `keyBits` long; the encrypted value is padded).

Where: `refinery/lib/ole/crypto.py:470` (`ECMA376Agile.makekey_from_password` returns the whole
decryption) and `:683-690` (`OOXMLFile.load_key` never applies `key_data`'s `keyBits`).

Rust: matches the reference (`agile_makekey_from_password`).

## 4. PowerPoint: an encryption session record that reaches over the stream end crashes

What happens: when the length of the `CryptSession10Container` (record type 0x2F14) extends past
the end of the `PowerPoint Document` stream, zeroing it resizes a `bytearray` while a
`memoryview` of it exists.

    $ $PY officecrypt k < temp/office/crypt/corpus/ppt_crypt_len_overflow.bin
    failure in officecrypt: exception of type BufferError; Existing exports of data: object cannot be re-sized

What should happen: the record is zeroed up to the end of the stream (or the file is rejected
with a `DecryptionError`).

Where: `refinery/lib/ole/crypto.py:1316-1321` (`Ppt97File.decrypt`, `mv = memoryview(dec_ba)`
followed by `dec_ba[offset:offset + 8 + rh.rec_len] = b'\x00' * (8 + rh.rec_len)`).

Suggested fix: compute `end = min(offset + 8 + rh.rec_len, len(dec_ba))` and assign
`b'\x00' * (end - offset)`, or release the view before.

Rust: matches the reference (raises `BufferError` exactly when the record does not fit,
`src/ole/crypto/office97.rs`, `Ppt97File::decrypt`).

## 5. PowerPoint: only the last edit is read (dead loop)

What happens: `_construct_persist_object_directory` walks the chain of `UserEditAtom`s with
`for _ in range(1):`, so the loop body runs once and the `offset_last_edit` handling after it is
dead code. A presentation that was saved incrementally (several edits, each with a persist
directory of the objects it changed) gets a persist object directory with only the objects of
the last edit; objects of earlier edits are neither found for the encryption session nor
decrypted.

Where: `refinery/lib/ole/crypto.py:1205-1213`.

Suggested fix: loop until `offset_last_edit == 0` (with a guard against cycles), as
`msoffcrypto` does.

Rust: matches the reference (reads one edit, `construct_persist_object_directory`).
