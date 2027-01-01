# Defects in the reference: `crypto.hash` and `crypto.keyderive`

All commands run from `the repository root` in Git Bash, with `P=oracle/.venv/Scripts/python.exe`.
Paths are relative to `refinery`.

## 1. `xxh` returns its input unchanged; `-t` returns the binary digest

`xxh.__init__` passes its switch `text` to `HashUnit.__init__` positionally, where the first
parameter is `reps`. Without `-t` the hash is applied `False` = 0 times; with `-t` it is applied
once, but `text` stays false.

    $ printf 'abc' | $P -I conformance/tools/pyunit.py xxh | od -An -c
       a   b   c
    $ printf 'abc' | $P -I conformance/tools/pyunit.py xxh -t | od -An -tx1
     32 d1 53 ff

Expected: `xxh` emits the 4 bytes `32 d1 53 ff` (XXH32 of `abc`, seed 0), `xxh -t` emits the text
`32d153ff`, and `-r` exists like for every other hash unit.

- File: `refinery/units/crypto/hash/xxhash.py:17`
- Fix: `super().__init__(text=text, seed=seed)`, and accept `reps` as the other seeded hashes do.
- Rust: matches the reference (`src/units/crypto/hash/xxhash.rs`).

## 2. `keccak` fails for every input

`Cryptodome.Hash.keccak.new` accepts keyword arguments only and requires `digest_bits`; the
metaclass calls it as `new(data)`.

    $ printf 'abc' | $P -I conformance/tools/pyunit.py keccak -t
    failure in keccak: exception of type TypeError; new() takes 0 positional arguments but 1 was given

Expected: a Keccak digest. The unit has to choose a size, for example
`keccak.new(data=data, digest_bits=256)`, or offer it as an option.

- File: `refinery/units/crypto/hash/cryptographic.py:62` (constructor call at line 47)
- Rust: fails for every input as well, because no digest size can be inferred from the reference.

## 3. `shake128` and `shake256` fail for every input

`hashlib.shake_128(data).digest()` needs the output length.

    $ printf 'abc' | $P -I conformance/tools/pyunit.py shake128 -t
    failure in shake128: exception of type TypeError; digest() missing required argument 'length' (pos 1)

Expected: a digest of a default or selectable length (for example 32 and 64 bytes).

- File: `refinery/units/crypto/hash/cryptographic.py:75-76` (digest call at line 27)
- Fix: give these two units a `size` argument and call `.digest(size)`.
- Rust: fails for every input as well.

## 4. `ripemd128` is wrong for inputs of length 56 modulo 64

The padding is computed as `P = (56 - N) % 64` and `P - 1` zero bytes are added after the
`0x80` marker. For `N % 64 == 56` this is `P = 0`, so `b'\x00' * -1` adds nothing and the padded
message is `N + 9` bytes long, one more than a whole number of blocks. The last byte (the top
byte of the bit count) is dropped by `chunks.unpack`, and the block that the standard requires
is never added.

    $ printf 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq' | $P -I conformance/tools/pyunit.py ripemd128 -t
    053886658f5236e9e6e057ccfd4b83c9

Expected (official RIPEMD-128 test vector for this 56 byte message):
`a1aa0689d0fafa2ddc22e88b49133a06`. All other lengths are correct (`abc` gives
`c14a12199c66e4ba84636b0f69144c77`).

- File: `refinery/lib/crypto/ripemd128.py:14-15`
- Fix: `P = (55 - N) % 64` and `msg += b'\x80' + b'\x00' * P + ...`.
- Rust: matches the reference, including the wrong digests (`ripemd128` in
  `src/units/crypto/hash/cryptographic.rs`).

## 5. `hmac` cannot be instantiated

`hmac` derives from `KeyDerivation`, overrides `process`, but does not define the abstract method
`keystream`.

    $ printf 'key' | $P -I conformance/tools/pyunit.py hmac s:msg
    failure in hmac: initialization failed: Can't instantiate abstract class hmac without an implementation for abstract method 'keystream'

Expected: the HMAC-SHA1 of the message `msg` under the key `key`, which is
`102900b72b7bf1031eec76b4804b66052376896b` (`hmac.new(b'key', b'msg', 'sha1')`).

- File: `refinery/units/crypto/keyderive/hmac.py:6`
- Fix: add a `keystream` method (it can simply return the digest; `process` can then go).
- Rust: implements what `process` would compute (input = key, `salt` = message, `size` ignored);
  checked by hand against `hmac`/`Cryptodome.Hash.HMAC` for all eight hash algorithms. There are
  no conformance vectors for this unit, because the reference produces none.

## 6. `pbkdf1` re-encodes the password as Latin-1

The unit decodes the input as UTF-8 and passes a `str` to `Cryptodome.Protocol.KDF.PBKDF1`, which
encodes strings as Latin-1. A password with non-ASCII characters is therefore hashed with other
bytes than it consists of, a password with characters above U+00FF is rejected, and a password
that is not valid UTF-8 is rejected too.

    $ printf 'p\xc3\xa4ss' | $P -I conformance/tools/pyunit.py pbkdf1 16 s:saltsalt 2 | od -An -tx1
     0d bd ef 69 8f b2 32 5f 20 81 ad d5 12 5c c0 5b
    $ printf 'p\xe2\x82\xacss' | $P -I conformance/tools/pyunit.py pbkdf1 16 s:saltsalt 2
    failure in pbkdf1: exception of type UnicodeEncodeError; 'latin-1' codec can't encode character '\u20ac' ...

Expected for the first command: `65d368325a4572a12cdae0e75f436d77`, which is
`sha1(sha1(b'p\xc3\xa4ss' + b'saltsalt'))[:16]`. The second should work the same way.

- File: `refinery/units/crypto/keyderive/pbkdf1.py:21`
- Fix: pass `bytes(seed)` instead of `codecs.decode(seed, self.codec)`.
- Rust: matches the reference (`src/units/crypto/keyderive/pbkdf1.rs`).

## 7. `kblob` cannot return any RSA key

For `PUBLICKEYBLOB` and `PRIVATEKEYBLOB`, `bytes(blob.key)` calls `str(self)`, which calls the
method `self.key()` that does not exist (the method is named `convert`). The `AttributeError` is
turned into "unable to derive key", so the unit only works for `PLAINTEXTKEYBLOB` and
`SIMPLEBLOB`.

    $ $P -I -c "import sys; sys.stdout.buffer.write(bytes.fromhex('0602000000a40000')+b'RSA1'+bytes.fromhex('4000000001000100')+bytes(range(1,9)))" | $P -I conformance/tools/pyunit.py kblob
    failure in kblob: exception of type ValueError; unable to derive key from PUBLICKEYBLOB

Expected: the PEM encoded public key.

- File: `refinery/lib/crypto/mscrypto.py:175` and `:228`
- Fix: `return self.convert().export_key(format='PEM')` (and `.decode()` for `__str__`).
- Rust: fails for these BLOB types like the reference.

## 8. `scrypt` cannot use more than 32 MiB

`hashlib.scrypt` is called without `maxmem`, so OpenSSL's default limit of 32 MiB applies. The
unit's default (N=16384, r=8) is the largest standard setting that still works; the common
N=32768 fails.

    $ printf 'password' | $P -I conformance/tools/pyunit.py scrypt 32 s:salt 32768
    failure in scrypt: exception of type ValueError; [digital envelope routines] memory limit exceeded

Expected: the derived key.

- File: `refinery/units/crypto/keyderive/scrypt.py:34`
- Fix: pass `maxmem=128 * r * (n + p + 2) + margin`.
- Rust: applies the same limit (`SCRYPT_MAX_MEM` in `src/units/crypto/keyderive/scrypt.rs`); the
  check is one line and can be dropped.

## 9. A negative `size` of a key derivation unit cuts bytes off the end

`KeyDerivation.process` ends with `buf[:nb]`. For units whose key stream is a byte string
(`deskd`, `ucrypt`, `mscdk`, `mspdb`, `pbkdf1`), a negative size is not rejected but returns the
stream without its last bytes; for generator units (`hkdf`, `pbkdf2`) it raises an unrelated
`ValueError` from `islice`.

    $ printf 'password' | $P -I conformance/tools/pyunit.py deskd -- -2 | od -An -tx1
     89 10 85 6e ba 8c

Expected: an error saying that the size cannot be negative.

- File: `refinery/units/crypto/keyderive/__init__.py:89-94`
- Rust: matches the reference (`from_buffer` in `src/units/crypto/keyderive/mod.rs`).

## 10. Murmur version 3 units do not reduce the seed

`mmh32`, `mmh128x64` and `mmh128x32` start with `h = seed` and mask only after the first rotation,
so the bits of a seed beyond the width of the hash leak into the result. A seed is a 32 bit
value in every other implementation (the version 2 functions here do mask it).

    $ printf '0123456789abcdef' | $P -I conformance/tools/pyunit.py m3h 5 -t
    c320496d
    $ printf '0123456789abcdef' | $P -I conformance/tools/pyunit.py m3h 0x100000005 -t
    cc0d53cd

Expected: both give `c320496d`, or seeds that are out of range are rejected. `maru` has the
same origin with a different symptom: a seed outside of 0..2^64-1 raises `OverflowError` in
`to_bytes`.

- File: `refinery/lib/crypto/murmur.py:31`, `:84`, `:190`
- Fix: `h1 = seed & 0xFFFFFFFF` (and the 64 bit mask in `mmh128x64`).
- Rust: matches the reference (`src/units/crypto/hash/murmur.rs` keeps the seed in an integer of
  twice the width).
