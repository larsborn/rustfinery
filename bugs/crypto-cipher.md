# Defects in the reference: `crypto.cipher`

All reproductions were run with `oracle\.venv\Scripts\python.exe -I` against the
checkout in `refinery`. The script `temp/crypto-cipher/bugcheck.py` runs all of them at once
and printed the outputs quoted below. Paths are relative to `refinery`.

## 1. `salsa`, `chacha`, `xsalsa`, `xchacha`: 16 byte keys use the constant for 32 byte keys

`LatinCipher.__init__` doubles a 16 byte key and only then derives the default magic constant
from `len(key)`, so the constant is always `expand 32-byte k`. Salsa20 and ChaCha with 128 bit
keys are defined with `expand 16-byte k`.

    emit h:0000000000000000000000000000000000000000000000000000000000000000 | salsa   h:2b7e151628aed2a6abf7158809cf4f3c REFINERY | hex -R
      1361042a18803303565ce0d2671da71e01b573dadc640c7ae38f330db963a21c
    emit h:00..00 (32 bytes) | salsa20 h:2b7e151628aed2a6abf7158809cf4f3c REFINERY | hex -R
      40fcff537b316b9ff6268bc1ef3f42f3d48ed14c7b62f88032bb6ecfcc78079e
    emit h:00..00 (32 bytes) | salsa h:2b7e151628aed2a6abf7158809cf4f3c REFINERY -m "expand 16-byte k" | hex -R
      40fcff537b316b9ff6268bc1ef3f42f3d48ed14c7b62f88032bb6ecfcc78079e

Expected: `salsa` agrees with `salsa20` (PyCryptodome) for 16 byte keys, as it does for 32 byte
keys. File: `refinery/units/crypto/cipher/salsa.py:60` and `:70`. Fix: remember the original
key length before doubling and use it for the magic.

Rust matches the reference (`latin.rs`, `Latin::new`).

## 2. `seal`: not SEAL 3.0, and it fails after 135168 bytes

Two defects in `SEAL_Cipher.__iter__`:

- `rotr32(0x08, self.counter_outside)` passes the arguments in the wrong order (the signature
  is `rotr32(x, c)`): the constants 8, 16, 24 are rotated by the counter instead of the counter
  by them. `rotr32(0x08, 0)` is 8 where `rotr32(0, 0x08)` is 0, so even the first block is
  wrong, and once the counter exceeds 32 the shift count is negative.
- `rotr9` masks with `0xFFFFFFF` (28 bits) instead of `0xFFFFFFFF`, so it drops four bits
  instead of rotating.

Reproduction of the crash (key is the SHA-1 initial state, input is zero bytes):

    seal h:67452301efcdab8998badcfe10325476c3d2e1f0   on 135168 zero bytes: works
    seal h:67452301efcdab8998badcfe10325476c3d2e1f0   on 135184 zero bytes: ValueError: negative shift count

Check against the test vector of the SEAL 3.0 paper (a = 67452301 efcdab89 98badcfe 10325476
c3d2e1f0, n = 013577af, output starts 37a00595 9b84c49c a4be1e05 0673530f): a copy of the
loop with both defects corrected (in `bugcheck.py`, function `fixed`) gives exactly these words
for n = 013577af, so the tables are right and only the two lines are wrong. For n = 0, the
only value the unit supports, the corrected code gives `e88f195b feebaf96 0c4d7838 f34ca16c`,
the unit gives `66fd0d53 e4f6da99 2178ca8c b3e9a62a`.

File: `refinery/units/crypto/cipher/seal.py:102` and `:106-108`. Fix: `rotr32(self.counter_outside, 0x08)`
etc., and the mask `0xFFFFFFFF` in `rotr9`.

Rust matches the reference, including the error after 135168 bytes (`streams.rs`, `Seal`).

## 3. CFB of `refinery.lib.crypto` with segments shorter than a block and unaligned data

`CFB.encrypt`/`decrypt` shift the register with `S[:-s], S[-s:] = memoryview(S)[s:], c`. When
the data ends inside a block, `c` is shorter than a segment (or empty) and the register `S`
shrinks. If another segment of that block follows, the block cipher is called with a block
that is too short. What then happens depends on the cipher:

    aria     K16 -m cfb -S 16 -R   on 19 bytes: error: unpack requires a buffer of 16 bytes
    rijndael K16 -m cfb -S 16 -R   on 19 bytes: error: unpack requires a buffer of 16 bytes
    gost     K32 -m cfb -S 16 -R   on 19 bytes: ValueError: not enough values to unpack (expected 2, got 1)
    gost     K32 -m cfb -S 16      on 19 bytes: BufferError: Existing exports of data: object cannot be re-sized
    rc5      K16 -m cfb -S 16 -R   on 19 bytes: 19 bytes of output (RC5 reads the short block with int.from_bytes)
    aes      K16 -m cfb -S 16 -R   on 19 bytes: 19 bytes of output (PyCryptodome)

(K16 = `h:2b7e151628aed2a6abf7158809cf4f3c`, K32 = `h:603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4`,
input `h:000102..12`.) The `BufferError` of the decryption comes from the fallback in
`StandardCipherUnit.decrypt`: the `ValueError` of the cipher is taken for "data not aligned",
and `del data[-overlap:]` then fails because the memoryview of the first attempt is still
alive; the first attempt has also already decrypted the leading blocks in place.

Expected: a partial last segment is XORed with the key stream like in PyCryptodome and nothing
is processed after it. File: `refinery/lib/crypto/__init__.py:445` and `:465`; fallback at
`refinery/units/crypto/cipher/__init__.py:267-276`. Fix: stop the loop at the first incomplete
segment; in the fallback, only catch the alignment error (`DataUnaligned`) and do not decrypt
in place before the length is checked.

Rust reports an error in the cases where the reference fails and gives the same output
otherwise (`core.rs`, `refinery_crypt`).

## 4. `xxtea`: padding uses the block size of the previous chunk; CTR mode only works for 8 byte blocks

`xxtea` stores the block size on the unit in `_prepare_block`, which runs in `encrypt` and
`decrypt`. `BlockCipherUnitBase.reverse` pads before that with `self.block_size`, which is
still the value of the previous chunk (or the class default 8 for the first chunk):

    u = xxtea(K16, reverse=True)       # default --block-size 1: the chunk is one block
    u.act(12 zero bytes)  -> 16 bytes
    u.act(4 zero bytes)   -> 16 bytes   (padded to the 16 bytes of the previous chunk)
    a fresh unit on 4 zero bytes -> 8 bytes

So the output for a chunk depends on the chunks before it. In addition, CTR mode fails for
every block size other than 8, because `BlockCipherFactory.new` builds the mode for the block
size of the cipher class while the unit builds the counter for the actual one:

    xxtea K16 -m ctr -R  on 48 bytes: ValueError: Information in counter object does not align with block size.

Files: `refinery/units/crypto/cipher/xxtea.py:66-81`, `refinery/units/crypto/cipher/__init__.py:164`,
`refinery/lib/crypto/__init__.py:707`. Fix: compute the block size before padding (for the
default of one block per chunk, pad to a multiple of 4), and pass the instance block size to
the CTR mode.

Rust matches the reference (`xxtea.rs`).

## 5. `aes`: the modes KW, KWP and OCB that the unit offers do not work

`extract_options(cipher, 'MODE_', 'SIV', 'OPENPGP')` also offers `KW` and `KWP`, whose
PyCryptodome objects have `seal`/`unseal` but no `encrypt`/`decrypt`, and `OCB`, which holds
back an incomplete last block and needs a final `encrypt()` call that the unit never makes:

    aes K16 -m kw  -R                 on 16 bytes: AttributeError: 'KWMode' object has no attribute 'encrypt'
    aes K16 -m ocb -i 12345678 -R     on 34 bytes: 32 bytes of output, the last two bytes are lost
    aes K16 -m ocb -i 12345678 -R -t 16 on 32 bytes: TypeError: digest() cannot be called now for this cipher

Expected: either the modes are excluded like SIV and OPENPGP, or they are driven with the
calls they need. File: `refinery/units/crypto/cipher/__init__.py:218` (mode list), `:262-276`.

Rust matches the reference: KW/KWP fail, OCB returns the complete blocks and has no tag.

## 6. Authenticated modes: a tag shorter than the default can be produced but never verified

For encryption, `--tag N` sets `mac_len`; for decryption `mac_len` is not passed, so the cipher
compares the given tag with one of the default length:

    aes K16 -m gcm -i 123456789012 -R -t 12   on "hello world"  -> tag b5566677bbf97a1e80039e20
    aes K16 -m gcm -i 123456789012 -t h:b5566677bbf97a1e80039e20 on that output: ValueError: MAC check failed

For CCM the tag length even enters the computation of the tag, so no prefix comparison would
help there. File: `refinery/units/crypto/cipher/__init__.py:375-378` and `:344-351`. Fix: pass
`mac_len=len(tag)` when decrypting with a binary tag.

Rust matches the reference.

## 7. Padding removal: `IndexError` on empty data, and ISO 7816 accepts a block without marker

    aes K16                on empty input: IndexError: bytearray index out of range
    aes K16 -p iso7816     on the ECB encryption of 16 x "A" + 16 zero bytes: the 32 bytes come back unchanged, no error

`unpad_pkcs7`/`unpad_x923` index `data[-1]` without checking the length, and `unpad_iso7816`
returns normally when the last block consists of zero bytes only, although no `0x80` marker
was found. File: `refinery/lib/crypto/__init__.py:179`, `:190`, `:198-208`. Fix: raise
`ValueError` for empty data and when the loop of `unpad_iso7816` ends without a marker.

Rust matches the reference.

## 8. `simon`, `speck`, `rijndael`: `KeyError` instead of the prepared error message

The key setters look up the number of rounds before the `try` that turns an unsupported
combination of block size and key length into a readable `ValueError`:

    simon K16 -b 4 -R  on 8 bytes: KeyError: 16

File: `refinery/units/crypto/cipher/simon.py:79`, `speck.py:60`, `rijndael.py:492`. Fix: move
the lookup into the `try` block (or use `.get`).

Rust reports an error as well.

## 9. `vigenere`: letters outside the alphabet lose their case

When the unit is not case sensitive, an uppercase letter is lowered before it is looked up,
and if it is not in the alphabet, the lowered letter is written to the output:

    emit "ÄBC" | vigenere key   ->  "äXE"  (the Ä became ä)

File: `refinery/units/crypto/cipher/vigenere.py:75-79`. Fix: keep the original letter for the
`yield` in the `except ValueError` branch.

Rust matches the reference.

## 10. `rsa`: OAEP decryption never works with a Microsoft `PRIVATEKEYBLOB`

Sections 10 to 17 are reproduced by `temp/crypto-cipher/rsa/bugs.py`, which printed the
outputs quoted below. The key is the 512 bit test key of `test_rsakey.py`, `BLOB` is the same
key converted with `rsakey blob`, and the input is `PKCS1_OAEP.new(key).encrypt(b'secret')`.

    rsa PEM  --padding=OAEP   ->  b'secret'
    rsa BLOB --padding=OAEP   ->  ValueError: Incorrect decryption.
    rsa BLOB                  ->  RefineryPartialResult: No padding worked, returning raw decrypted blocks.

`PRIVATEKEYBLOB.convert` passes the coefficient of the blob to PyCryptodome as the sixth
component of the key. The blob stores the inverse of q modulo p, PyCryptodome expects the
inverse of p modulo q (`u`). `RSA.construct` therefore always rejects the key ("Invalid RSA
component u with p"), the `except` branch builds an unchecked `RsaKey` with the wrong `u`, and
`PKCS1_OAEP` decrypts with the Chinese remainder theorem using that `u`. The raw operations of
the unit use `pow(m, d, n)` and are not affected, and neither is `rsakey`.

Expected: the same result as with the PEM key. File: `refinery/lib/crypto/mscrypto.py:203-225`.
Fix: leave the coefficient out (`RSA.construct((n, e, d, p, q))` computes it), and use
`u=Integer(p).inverse(q)` in the unchecked fallback.

Rust matches the reference: it decrypts OAEP with the coefficient of the blob and fails in the
same way (`rsa.rs`, `import_cryptokey` and `oaep_decrypt`).

## 11. `rsakey`, `rsa`: a `BCRYPT_RSAPRIVATE_BLOB` cannot be read

A CNG blob with the magic `RSA2` contains the exponent, the modulus and both primes, but not
the private exponent. `BCRYPT_RSAKEY_BLOB.convert` passes `None` for it:

    rsakey <BCRYPT_RSAPRIVATE_BLOB>      ->  TypeError: unsupported operand type(s) for %: 'NoneType' and 'int'
    rsakey -p <BCRYPT_RSAPRIVATE_BLOB>   ->  -----BEGIN PUBLIC KEY----- ...

Expected: the private key. File: `refinery/lib/crypto/mscrypto.py:138-142` and `:154-158`.
Fix: when `exp_private` is `None`, compute it as the inverse of the exponent modulo
`lcm(p-1, q-1)` before calling `RSA.construct`.

Rust reports an error as well.

## 12. `rsa`: `--rsautl` and `--swapkeys` fail with a public key

The unit decrypts with the public exponent when it is given a public key, which is what
`openssl rsautl -verify` does. With the option that is documented as "act as rsautl", this
breaks, because `self.pub` then reads the private exponent of a key that has none. The input is
a PKCS#1 v1.0 padded message that was raised to the private exponent:

    rsa PUBLIC              ->  b'signed message'
    rsa PUBLIC --rsautl     ->  ValueError: A public key was given for decryption and rsautl mode resulted in an error: No private exponent available for public keys
    rsa PUBLIC --swapkeys   ->  (the same error)

`rsa PUBLIC -R --rsautl` fails with the bare `AttributeError`. Expected: `--rsautl` with a
public key gives the same result as no option. File: `refinery/units/crypto/cipher/rsa.py:136-141`
and `:277-283`. Fix: use `self.key.e` directly in the branch for public keys (and in `reverse`
when the key is public), independent of `swapkeys`.

Rust matches the reference (an error in all of these cases).

## 13. `rsa -R`: blocks are split for PKCS#1 v1.5 even when OAEP is used

`reverse` splits the input into blocks of `blocksize - 11` bytes, the capacity of PKCS#1 v1.5.
OAEP with SHA-1 holds `blocksize - 42` bytes. With `--padding=OAEP`, every input that is longer
than that fails, although it could be split; with the default `AUTO`, the unit silently changes
from OAEP to PKCS#1 v1.5 as soon as the input has more than `blocksize - 42` bytes. For the
512 bit key (64 bytes):

    rsa PUBLIC -R --padding=OAEP,  22 bytes   ->  64 bytes
    rsa PUBLIC -R --padding=OAEP,  23 bytes   ->  ValueError: Plaintext is too long.
    rsa PUBLIC -R --padding=OAEP, 200 bytes   ->  ValueError: Plaintext is too long.

Expected: 200 bytes are encrypted as 10 OAEP blocks. File:
`refinery/units/crypto/cipher/rsa.py:286-288` (and `:130-133`). Fix: choose the size of the
plain text blocks by the padding (`blocksize - 42` for OAEP, `blocksize - 11` for PKCS#1, and
`blocksize` or `blocksize - 1` without padding).

Rust matches the reference.

## 14. `rsa -R`: keys shorter than 12 bytes lose the input or raise an unrelated error

`_blocksize_plain` is `blocksize - 11`. For a modulus of less than 11 bytes it is negative,
`splitchunks` yields nothing, and the unit outputs an empty chunk for every input without any
error. For a modulus of exactly 11 bytes it is zero:

    emit A | rsa FFFFFFFFFFFFFFC5:03 -R -t          ->  b''   (no error)
    emit A | rsa 800000000000000000000B:03 -R -t    ->  ValueError: range() arg 3 must not be zero

Expected: an error that says that the key is too short for the padding (or, with `-t`, raw
RSA with the full block size). File: `refinery/units/crypto/cipher/rsa.py:130-133` and `:288`,
`refinery/lib/tools.py:323-327`. Fix: raise a `ValueError` in `reverse` when
`_blocksize_plain < 1`.

Rust matches the reference.

## 15. `rsakey`, `rsa`: short keys end in `EOF`, and keys below 24 bytes are never tried as DER

`normalize_rsa_key` probes the Microsoft formats with `except ValueError`, but the struct
reader raises `refinery.lib.structures.EOF`, which is an `EOFError`, when the data is shorter
than the header (8 bytes for `CRYPTOKEY`, 24 bytes for `BCRYPT_RSAKEY_BLOB`). The exception
leaves the function, so `RSA.import_key` is never reached:

    emit hello | rsakey                    ->  EOF: Unexpected end of buffer; attempted to read 8 bytes, but got only 5.
    emit h:3006020123020103 | rsakey       ->  EOF: Unexpected end of buffer; attempted to read 24 bytes, but got only 8.
    emit 23:03 | rsakey                    ->  -----BEGIN PUBLIC KEY----- ...   (the same key as text)

The same happens for a truncated key blob of any size. Expected: "RSA key format is not
supported" for the first, the public key for the second. File:
`refinery/units/crypto/cipher/rsa.py:61-80`, `refinery/lib/structures.py:73`. Fix: catch
`(ValueError, EOFError)` in both places.

Rust matches the reference (an error in these cases).

## 16. `mscrypto`: `str()` and `bytes()` of the RSA key structures raise `AttributeError`

    str(CRYPTOKEY.Parse(blob).key)   ->  AttributeError: 'PRIVATEKEYBLOB' object has no attribute 'key'

`RSAPUBKEY.__str__` and `PRIVATEKEYBLOB.__str__` call `self.key()`, the method is named
`convert`; `export_key` also returns `bytes`, not `str`. File:
`refinery/lib/crypto/mscrypto.py:174-178` and `:227-231`. Fix:
`return self.convert().export_key(format='PEM').decode('ascii')`. No unit in this group calls
these methods; nothing to match in Rust.

## 17. `rsakey`, `rsa`: an XKMS key with `D` but without `P` and `Q` can hang forever

When the XML has no primes, `RSA.construct` of PyCryptodome computes them from both exponents.
Its loop `while t % 2 == 0: t //= 2` over `t = d*e - 1` never ends when `d*e == 1`:

    emit "<RSAKeyPair><Modulus>DKE=</Modulus><Exponent>AQ==</Exponent><D>AQ==</D></RSAKeyPair>" | rsakey
      (still running after 5 seconds; it does not return)

Expected: `ValueError`. File: `refinery/units/crypto/cipher/rsa.py:50-60` (the cause is in
`Cryptodome/PublicKey/RSA.py:600-605`). Fix: reject keys with `d * e <= 1` in
`normalize_rsa_key` before `RSA.construct` is called.

Rust does not follow the reference here and reports
`Unable to compute factors p and q from exponent d.`

## 18. `hc128`, `rabbit`, `seal`: `--stateful` does not continue the key stream

`StreamCipherUnit.encrypt` calls `iter(self._keystream)` for every chunk. For the units whose
`keystream()` is a generator this continues the stream. `hc128`, `rabbit` and `seal` return a
cipher object with an `__iter__` method instead, so every chunk starts a new iteration over the
current state: HC-128 restarts at table index 0, Rabbit drops the rest of its 16 byte block,
and SEAL starts its current block of 1024 bytes again, which repeats key stream.

    python -I temp/crypto-cipher/stateful.py seal 67452301efcdab8998badcfe10325476c3d2e1f0 5 1024 1030 8
      seal [5, 1024, 1030, 8] NOT continuous
         530dfd6699 5
         530dfd6699daf6e48cca78212aa6e9b38cb1dee499baba8f 1024
         530dfd6699daf6e48cca78212aa6e9b38cb1dee499baba8f 1030
         288f7eb7bd957536 8
    (same script: hc128 with chunks 5 7 4096 8 and rabbit with 5 16 7 are "NOT continuous";
     hc256, isaac, sosemanuk and chacha are "continuous")

Expected: the concatenated chunks equal the result for the unsplit data. Files:
`refinery/units/crypto/cipher/__init__.py:96` and `:114`, `hc128.py:84`, `rabbit.py:109`,
`seal.py:196`. Fix: store `iter(self.keystream())` in `filter`.

Rust matches the reference (`stream.rs`, `KeyStream::reiterate`).
