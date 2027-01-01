# Defects found in the Python implementation

This is the list of defects in [Binary Refinery](https://github.com/binref/refinery) that were
found while re-implementing it in Rust. Each one was found by comparing the two implementations
or by reading the Python code that was being ported, and — unless its report says otherwise —
reproduced against the checkout in `P:\refinery` (`upstream/master` at `8a6dca615`, version
0.11.4). The detailed reports are in `bugs/`: what happens, what should happen, the exact
reproduction, the file and line, and a suggested fix.

Unless a report says otherwise, Rustfinery reproduces the behaviour of the reference, so that
both give the same output; each such place in the Rust code has a comment that points here.

**678 defects** in 70 areas.

## Core: argument parsing, expressions, frames, meta variables

9 defects, details in [`bugs/core.md`](bugs/core.md).

| Id | Summary |
|----|---------|
| [core-1](bugs/core.md#1-the-log-level-of-a-unit-belongs-to-its-class-so-one-instance-changes-how-another-fails) | The log level of a unit belongs to its class, so one instance changes how another fails |
| [core-2](bugs/core.md#2-a-last-argument-that-starts-with--turns-on-squeezing-even-when-it-is-data) | A last argument that starts with `[]` turns on squeezing even when it is data |
| [core-3](bugs/core.md#3-human-readable-sizes-never-use-the-unit-bytes) | Human-readable sizes never use the unit "BYTES" |
| [core-4](bugs/core.md#4-snip--s-rejects-every-slice-that-has-a-step) | `snip -s` rejects every slice that has a step |
| [core-5](bugs/core.md#5-pick-gives-picked-chunks-the-meta-variables-of-the-first-chunk-in-the-frame) | `pick` gives picked chunks the meta variables of the first chunk in the frame |
| [core-6](bugs/core.md#6-a-meta-variable-used-as-a-slice-is-evaluated-with-eval-sample-data-can-run-code) | A meta variable used as a slice is evaluated with `eval`: sample data can run code |
| [core-7](bugs/core.md#7-a-slice-that-starts-with-a-negative-number-is-rejected-as-an-unknown-option) | A slice that starts with a negative number is rejected as an unknown option |
| [core-8](bugs/core.md#8-pick-fails-when-a-slice-with-an-end-is-followed-by-a-slice-without-a-start) | `pick` fails when a slice with an end is followed by a slice without a start |
| [core-9](bugs/core.md#9-a-unit-that-is-used-as-a-handler-turns-an-integer-into-that-many-zero-bytes) | A unit that is used as a handler turns an integer into that many zero bytes |

## Units: meta

6 defects, details in [`bugs/meta.md`](bugs/meta.md).

| Id | Summary |
|----|---------|
| [meta-1](bugs/meta.md#1-jamv-drops-the-whole-frame-when-its-first-visible-chunk-is-empty) | `jamv` drops the whole frame when its first visible chunk is empty |
| [meta-2](bugs/meta.md#2-pad-pads-too-little-when-the-padding-sequence-does-not-divide-the-missing-length) | `pad` pads too little when the padding sequence does not divide the missing length |
| [meta-3](bugs/meta.md#3-iff--ct--iff--in-never-terminate-when-the-container-is-an-integer) | `iff -ct` / `iff -in` never terminate when the container is an integer |
| [meta-4](bugs/meta.md#4-max-and-min-do-not-evaluate-their-key-as-an-expression) | `max` and `min` do not evaluate their key as an expression |
| [meta-5](bugs/meta.md#5-urn-the-switches--k-and--s-select-the-wrong-generators) | `urn`: the switches `-k` and `-s` select the wrong generators |
| [meta-6](bugs/meta.md#6-qf-fails-for-an-argument-that-depends-on-the-data-when-the-frame-starts-with-an-invisible-chunk) | `qf` fails for an argument that depends on the data when the frame starts with an invisible chunk |

## Units: blockwise

9 defects, details in [`bugs/blockwise.md`](bugs/blockwise.md).

| Id | Summary |
|----|---------|
| [blockwise-1](bugs/blockwise.md#1-alu-an-exception-in-an-expression-makes-the-unit-return-garbage-instead-of-failing) | `alu`: an exception in an expression makes the unit return garbage instead of failing |
| [blockwise-2](bugs/blockwise.md#2-xor-additional-arguments-are-silently-ignored-for-block-sizes-other-than-1-2-4-8) | `xor`: additional arguments are silently ignored for block sizes other than 1, 2, 4, 8 |
| [blockwise-3](bugs/blockwise.md#3-pack-for-bases-above-ten-the-pattern-accepts-one-letter-too-many) | `pack`: for bases above ten, the pattern accepts one letter too many |
| [blockwise-4](bugs/blockwise.md#4-map-the-default-value-cannot-be-used-with-single-byte-blocks) | `map`: the default value cannot be used with single-byte blocks |
| [blockwise-5](bugs/blockwise.md#5-shl-shr-rotl-rotr-the-shift-count-is-reduced-with-the-block-mask) | `shl`, `shr`, `rotl`, `rotr`: the shift count is reduced with the block mask |
| [blockwise-6](bugs/blockwise.md#6-add-sub-xor-a-negative-argument-without-a-block-size-takes-the-slow-path-with-a-warning) | `add`, `sub`, `xor`: a negative argument without a block size takes the slow path with a warning |
| [blockwise-7](bugs/blockwise.md#7-alu-the-seed-expression-is-given-one-variable-named-iamnvrlx) | `alu`: the seed expression is given one variable named `IAMNVRLX` |
| [blockwise-8](bugs/blockwise.md#8-map-a-single-integer-as-index-never-returns-and-consumes-all-memory) | `map`: a single integer as index never returns and consumes all memory |
| [blockwise-9](bugs/blockwise.md#9-shl-large-shift-counts-fail-with-memoryerror-depending-on-block-size-and-data) | `shl`: large shift counts fail with `MemoryError`, depending on block size and data |

## Units: encoding

11 defects, details in [`bugs/encoding.md`](bugs/encoding.md).

| Id | Summary |
|----|---------|
| [encoding-1](bugs/encoding.md#1-b58--f-and-b62--f-always-fail-the-patterns-base58-and-base62-do-not-compile) | `b58 -F` and `b62 -F` always fail: the patterns `base58` and `base62` do not compile |
| [encoding-2](bugs/encoding.md#2-bigint-never-returns-for-a-negative-number-with--d-and-a-base) | `bigint` never returns for a negative number with `-d` and a base |
| [encoding-3](bugs/encoding.md#3-base-never-returns-for-an-alphabet-with-a-single-letter) | `base` never returns for an alphabet with a single letter |
| [encoding-4](bugs/encoding.md#4-base-64--d-cannot-decode-anything-and--d-of-bigint-is-not-strict) | `base 64 -d` cannot decode anything, and `-d` of `bigint` is not strict |
| [encoding-5](bugs/encoding.md#5-b64--f-fails-without-numpy-its-fallback-is-never-reached-and-would-decide-differently) | `b64 -F` fails without numpy; its fallback is never reached and would decide differently |
| [encoding-6](bugs/encoding.md#6-url--r-leaves-most-punctuation-unescaped) | `url -R` leaves most punctuation unescaped |
| [encoding-7](bugs/encoding.md#7-esc-decodes-a-single-octal-digit-to-the-digit-itself) | `esc` decodes a single octal digit to the digit itself |
| [encoding-8](bugs/encoding.md#8-esc--u-fails-on-surrogate-pairs-and-esc-without--u-truncates-uxxxx) | `esc -u` fails on surrogate pairs, and `esc` without `-u` truncates `\uXXXX` |
| [encoding-9](bugs/encoding.md#9-escvb--r-writes-the-exclamation-mark-as-chr33) | `escvb -R` writes the exclamation mark as `Chr(33)` |
| [encoding-10](bugs/encoding.md#10-uuenc-takes-every-line-but-the-first-for-data-and-fails-with-internal-errors) | `uuenc` takes every line but the first for data and fails with internal errors |
| [encoding-11](bugs/encoding.md#11-escps-and-every-unicoded-unit-treats-the-parts-around-an-undecodable-byte-separately) | `escps` (and every `@unicoded` unit) treats the parts around an undecodable byte separately |

## Units: strings and misc

15 defects, details in [`bugs/strings.md`](bugs/strings.md).

| Id | Summary |
|----|---------|
| [strings-1](bugs/strings.md#1-trim-without-arguments-does-not-trim-form-feeds) | `trim` without arguments does not trim form feeds |
| [strings-2](bugs/strings.md#2-trim-never-returns-for-an-empty-junk-string) | `trim` never returns for an empty junk string |
| [strings-3](bugs/strings.md#3-xkey-the-two-gif-signatures-form-one-crib-that-can-never-match-a-gif) | `xkey`: the two GIF signatures form one crib that can never match a GIF |
| [strings-4](bugs/strings.md#4-xkey-fails-with-an-indexerror-when-the-range-of-key-lengths-reaches-the-data-length) | `xkey` fails with an `IndexError` when the range of key lengths reaches the data length |
| [strings-5](bugs/strings.md#5-xkey-the-method-label-is-a-number-and-keys-found-by-a-crib-get-no-label) | `xkey`: the method label is a number, and keys found by a crib get no label |
| [strings-6](bugs/strings.md#6-drp-returns-a-different-pattern-from-one-run-to-the-next-when-patterns-tie) | `drp` returns a different pattern from one run to the next when patterns tie |
| [strings-7](bugs/strings.md#7-datefix-mangles-iso-dates-without-a-time-and-dates-with-two-spaces) | `datefix` mangles ISO dates without a time, and dates with two spaces |
| [strings-8](bugs/strings.md#8-datefix-fails-for-timestamps-after-3001-01-19-on-windows) | `datefix` fails for timestamps after 3001-01-19 on Windows |
| [strings-9](bugs/strings.md#9-datefix-fails-for-digits-that-are-not-decimal-digits) | `datefix` fails for digits that are not decimal digits |
| [strings-10](bugs/strings.md#10-urlfix-emits-an-empty-chunk-for-input-that-is-no-url) | `urlfix` emits an empty chunk for input that is no URL |
| [strings-11](bugs/strings.md#11-urlfix-decodes-the-values-of-query-parameters-twice) | `urlfix` decodes the values of query parameters twice |
| [strings-12](bugs/strings.md#12-format-strings-resolve-the-names-of-python-builtins) | Format strings resolve the names of Python builtins |
| [strings-13](bugs/strings.md#13-bytestringwrapper__repr__-raises-keyerror-after-falling-back-to-latin1) | `ByteStringWrapper.__repr__` raises `KeyError` after falling back to latin1 |
| [strings-14](bugs/strings.md#14-text-units-read-a-single-zero-byte-and-similar-input-as-utf-16-and-fail) | Text units read a single zero byte (and similar input) as UTF-16 and fail |
| [strings-15](bugs/strings.md#15-run-always-sends-the-chunk-to-the-process-also-when--is-used-not-executed) | `run` always sends the chunk to the process, also when `{}` is used (not executed) |

## Units: crypto.hash and crypto.keyderive

10 defects, details in [`bugs/crypto-hash.md`](bugs/crypto-hash.md).

| Id | Summary |
|----|---------|
| [crypto-hash-1](bugs/crypto-hash.md#1-xxh-returns-its-input-unchanged--t-returns-the-binary-digest) | `xxh` returns its input unchanged; `-t` returns the binary digest |
| [crypto-hash-2](bugs/crypto-hash.md#2-keccak-fails-for-every-input) | `keccak` fails for every input |
| [crypto-hash-3](bugs/crypto-hash.md#3-shake128-and-shake256-fail-for-every-input) | `shake128` and `shake256` fail for every input |
| [crypto-hash-4](bugs/crypto-hash.md#4-ripemd128-is-wrong-for-inputs-of-length-56-modulo-64) | `ripemd128` is wrong for inputs of length 56 modulo 64 |
| [crypto-hash-5](bugs/crypto-hash.md#5-hmac-cannot-be-instantiated) | `hmac` cannot be instantiated |
| [crypto-hash-6](bugs/crypto-hash.md#6-pbkdf1-re-encodes-the-password-as-latin-1) | `pbkdf1` re-encodes the password as Latin-1 |
| [crypto-hash-7](bugs/crypto-hash.md#7-kblob-cannot-return-any-rsa-key) | `kblob` cannot return any RSA key |
| [crypto-hash-8](bugs/crypto-hash.md#8-scrypt-cannot-use-more-than-32-mib) | `scrypt` cannot use more than 32 MiB |
| [crypto-hash-9](bugs/crypto-hash.md#9-a-negative-size-of-a-key-derivation-unit-cuts-bytes-off-the-end) | A negative `size` of a key derivation unit cuts bytes off the end |
| [crypto-hash-10](bugs/crypto-hash.md#10-murmur-version-3-units-do-not-reduce-the-seed) | Murmur version 3 units do not reduce the seed |

## Units: crypto.cipher

18 defects, details in [`bugs/crypto-cipher.md`](bugs/crypto-cipher.md).

| Id | Summary |
|----|---------|
| [crypto-cipher-1](bugs/crypto-cipher.md#1-salsa-chacha-xsalsa-xchacha-16-byte-keys-use-the-constant-for-32-byte-keys) | `salsa`, `chacha`, `xsalsa`, `xchacha`: 16 byte keys use the constant for 32 byte keys |
| [crypto-cipher-2](bugs/crypto-cipher.md#2-seal-not-seal-30-and-it-fails-after-135168-bytes) | `seal`: not SEAL 3.0, and it fails after 135168 bytes |
| [crypto-cipher-3](bugs/crypto-cipher.md#3-cfb-of-refinerylibcrypto-with-segments-shorter-than-a-block-and-unaligned-data) | CFB of `refinery.lib.crypto` with segments shorter than a block and unaligned data |
| [crypto-cipher-4](bugs/crypto-cipher.md#4-xxtea-padding-uses-the-block-size-of-the-previous-chunk-ctr-mode-only-works-for-8-byte-blocks) | `xxtea`: padding uses the block size of the previous chunk; CTR mode only works for 8 byte blocks |
| [crypto-cipher-5](bugs/crypto-cipher.md#5-aes-the-modes-kw-kwp-and-ocb-that-the-unit-offers-do-not-work) | `aes`: the modes KW, KWP and OCB that the unit offers do not work |
| [crypto-cipher-6](bugs/crypto-cipher.md#6-authenticated-modes-a-tag-shorter-than-the-default-can-be-produced-but-never-verified) | Authenticated modes: a tag shorter than the default can be produced but never verified |
| [crypto-cipher-7](bugs/crypto-cipher.md#7-padding-removal-indexerror-on-empty-data-and-iso-7816-accepts-a-block-without-marker) | Padding removal: `IndexError` on empty data, and ISO 7816 accepts a block without marker |
| [crypto-cipher-8](bugs/crypto-cipher.md#8-simon-speck-rijndael-keyerror-instead-of-the-prepared-error-message) | `simon`, `speck`, `rijndael`: `KeyError` instead of the prepared error message |
| [crypto-cipher-9](bugs/crypto-cipher.md#9-vigenere-letters-outside-the-alphabet-lose-their-case) | `vigenere`: letters outside the alphabet lose their case |
| [crypto-cipher-10](bugs/crypto-cipher.md#10-rsa-oaep-decryption-never-works-with-a-microsoft-privatekeyblob) | `rsa`: OAEP decryption never works with a Microsoft `PRIVATEKEYBLOB` |
| [crypto-cipher-11](bugs/crypto-cipher.md#11-rsakey-rsa-a-bcrypt_rsaprivate_blob-cannot-be-read) | `rsakey`, `rsa`: a `BCRYPT_RSAPRIVATE_BLOB` cannot be read |
| [crypto-cipher-12](bugs/crypto-cipher.md#12-rsa---rsautl-and---swapkeys-fail-with-a-public-key) | `rsa`: `--rsautl` and `--swapkeys` fail with a public key |
| [crypto-cipher-13](bugs/crypto-cipher.md#13-rsa--r-blocks-are-split-for-pkcs1-v15-even-when-oaep-is-used) | `rsa -R`: blocks are split for PKCS#1 v1.5 even when OAEP is used |
| [crypto-cipher-14](bugs/crypto-cipher.md#14-rsa--r-keys-shorter-than-12-bytes-lose-the-input-or-raise-an-unrelated-error) | `rsa -R`: keys shorter than 12 bytes lose the input or raise an unrelated error |
| [crypto-cipher-15](bugs/crypto-cipher.md#15-rsakey-rsa-short-keys-end-in-eof-and-keys-below-24-bytes-are-never-tried-as-der) | `rsakey`, `rsa`: short keys end in `EOF`, and keys below 24 bytes are never tried as DER |
| [crypto-cipher-16](bugs/crypto-cipher.md#16-mscrypto-str-and-bytes-of-the-rsa-key-structures-raise-attributeerror) | `mscrypto`: `str()` and `bytes()` of the RSA key structures raise `AttributeError` |
| [crypto-cipher-17](bugs/crypto-cipher.md#17-rsakey-rsa-an-xkms-key-with-d-but-without-p-and-q-can-hang-forever) | `rsakey`, `rsa`: an XKMS key with `D` but without `P` and `Q` can hang forever |
| [crypto-cipher-18](bugs/crypto-cipher.md#18-hc128-rabbit-seal---stateful-does-not-continue-the-key-stream) | `hc128`, `rabbit`, `seal`: `--stateful` does not continue the key stream |

## Units: compression

32 defects, details in [`bugs/compression.md`](bugs/compression.md).

| Id | Summary |
|----|---------|
| [compression-1](bugs/compression.md#1-qlz-the-short-header-reads-the-decompressed-size-from-the-wrong-byte) | qlz: the short header reads the decompressed size from the wrong byte |
| [compression-2](bugs/compression.md#2-blz-out-of-bounds-read-of-the-verbatim-byte) | blz: out-of-bounds read of the verbatim byte |
| [compression-3](bugs/compression.md#3-blz-cannot-compress-empty-input-a-declared-size-of-zero-still-yields-one-byte) | blz: cannot compress empty input; a declared size of zero still yields one byte |
| [compression-4](bugs/compression.md#4-blz-sizes-of-the-modified-header-above-32-bits-escape-as-overflowerror) | blz: sizes of the modified header above 32 bits escape as OverflowError |
| [compression-5](bugs/compression.md#5-pure-python-fallbacks-behave-differently-from-the-compiled-modules) | Pure Python fallbacks behave differently from the compiled modules |
| [compression-6](bugs/compression.md#6-jcalg-a-literal-before-the-literal-size-was-set-crashes-with-typeerror) | jcalg: a literal before the literal size was set crashes with TypeError |
| [compression-7](bugs/compression.md#7-nrv2b--nrv2d--nrv2e-the-bits-argument-is-not-validated-and-every-error-is-retried-as-length-prefixed) | nrv2b / nrv2d / nrv2e: the `bits` argument is not validated, and every error is retried as "length prefixed" |
| [compression-1](bugs/compression.md#1-lzip-a-member-that-ends-on-a-dictionary-boundary-or-is-empty-fails-with-unboundlocalerror) | lzip: a member that ends on a dictionary boundary (or is empty) fails with UnboundLocalError |
| [compression-2](bugs/compression.md#2-lzip-a-wrong-crc-in-the-trailer-fails-with-attributeerror-instead-of-a-warning) | lzip: a wrong CRC in the trailer fails with AttributeError instead of a warning |
| [compression-3](bugs/compression.md#3-lzo-a-stream-that-starts-with-a-single-literal-first-byte-0x12-is-rejected) | lzo: a stream that starts with a single literal (first byte 0x12) is rejected |
| [compression-4](bugs/compression.md#4-lzo-the-m1-match-after-a-long-literal-run-tests-the-wrong-state) | lzo: the M1 match after a long literal run tests the wrong state |
| [compression-5](bugs/compression.md#5-lzo-block-headers-of-lzop-files-are-parsed-wrongly-unless-exactly-f_adler32_d-or-f_crc32_d-is-set) | lzo: block headers of lzop files are parsed wrongly unless exactly F_ADLER32_D (or F_CRC32_D) is set |
| [compression-6](bugs/compression.md#6-lzo-the-checksum-of-the-extra-header-field-is-computed-over-no-data) | lzo: the checksum of the extra header field is computed over no data |
| [compression-7](bugs/compression.md#7-lznt1-chunk-sizes-above-0x1000-are-accepted-with--r-but-produce-streams-the-unit-cannot-read) | lznt1: chunk sizes above 0x1000 are accepted with -R but produce streams the unit cannot read |
| [compression-8](bugs/compression.md#8-lznt1-the-truncation-check-compares-against-the-whole-input-not-the-remaining-bytes) | lznt1: the truncation check compares against the whole input, not the remaining bytes |
| [compression-1](bugs/compression.md#1-lzma-the-unit-cannot-decompress-its-own-raw-output--r) | lzma: the unit cannot decompress its own raw output (`-r`) |
| [compression-2](bugs/compression.md#2-lzma-filterfilter-passes-the-builtin-to-the-argument-table) | lzma: `filter=filter` passes the builtin to the argument table |
| [compression-3](bugs/compression.md#3-lzma-error-message-says-compression-failed-for-a-decompression-error) | lzma: error message says "Compression failed" for a decompression error |
| [compression-4](bugs/compression.md#4-zl-empty-input-raises-indexerror) | zl: empty input raises IndexError |
| [compression-5](bugs/compression.md#5-zl--w-8-is-offered-but-fails-for-raw-and-gzip-output) | zl: `-w 8` is offered but fails for raw and gzip output |
| [compression-6](bugs/compression.md#6-zl-a-truncated-stream-is-returned-as-a-complete-result) | zl: a truncated stream is returned as a complete result |
| [compression-7](bugs/compression.md#7-zstd-everything-after-the-first-frame-is-dropped-without-notice) | zstd: everything after the first frame is dropped without notice |
| [compression-1](bugs/compression.md#1-lzx-a-complete-stream-is-reported-as-a-failure) | `lzx`: a complete stream is reported as a failure |
| [compression-2](bugs/compression.md#2-lzx-the-compiled-decoder-loses-the-output-of-the-current-block-in-a-partial-result) | `lzx`: the compiled decoder loses the output of the current block in a partial result |
| [compression-3](bugs/compression.md#3-lzx-e8-translation-sizes-of-231-and-above-behave-differently-in-the-compiled-decoder) | `lzx`: E8 translation sizes of 2^31 and above behave differently in the compiled decoder |
| [compression-4](bugs/compression.md#4-mscf-lzms-a-raw-lzms-stream-can-practically-never-be-decompressed) | `mscf lzms`: a raw LZMS stream can practically never be decompressed |
| [compression-5](bugs/compression.md#5-mscf-the-size-error-names-the-chunk-size-of-the-header-instead-of-the-expected-size) | `mscf`: the size error names the chunk size of the header instead of the expected size |
| [compression-1](bugs/compression.md#1-64-bit-little-endian-elf-is-reported-as-big-endian) | 64-bit little endian ELF is reported as big endian |
| [compression-2](bugs/compression.md#2-64-bit-little-endian-mach-o-is-reported-as-big-endian) | 64-bit little endian Mach-O is reported as big endian |
| [compression-3](bugs/compression.md#3-truncated-headers-raise-instead-of-returning-none) | Truncated headers raise instead of returning None |
| [compression-4](bugs/compression.md#4-get_compression_type-keeps-a-shortened-view-after-a-failed-entropy-check) | get_compression_type keeps a shortened view after a failed entropy check |
| [compression-5](bugs/compression.md#5-minor-the-mpeg-transport-stream-check-reads-the-last-byte-of-the-buffer) | Minor: the MPEG transport stream check reads the last byte of the buffer |

## Regular expression patterns (refinery.lib.patterns)

13 defects, details in [`bugs/pyre.md`](bugs/pyre.md).

| Id | Summary |
|----|---------|
| [pyre-1](bugs/pyre.md#1-formatsnumarray-cannot-be-compiled) | `formats.numarray` cannot be compiled |
| [pyre-2](bugs/pyre.md#2-formatsbase58-and-formatsbase62-cannot-be-compiled) | `formats.base58` and `formats.base62` cannot be compiled |
| [pyre-3](bugs/pyre.md#3-formatsbase16s-backtracks-exponentially-when-fullmatch-fails) | `formats.base16s` backtracks exponentially when `fullmatch` fails |
| [pyre-4](bugs/pyre.md#4-formatshexdump-never-matches-a-dump-that-ends-with-a-line-break-and-takes-exponential-time-to-find-out) | `formats.hexdump` never matches a dump that ends with a line break, and takes exponential time to find out |
| [pyre-5](bugs/pyre.md#5-checksjson-backtracks-exponentially-on-input-without-a-closing-bracket) | `checks.json` backtracks exponentially on input without a closing bracket |
| [pyre-6](bugs/pyre.md#6-checksjson-accepts-none-and-rejects-null) | `checks.json` accepts `none` and rejects `null` |
| [pyre-7](bugs/pyre.md#7-formatsbase64-base64u-and-base64s-match-the-empty-string) | `formats.base64`, `base64u` and `base64s` match the empty string |
| [pyre-8](bugs/pyre.md#8-formatsbase92-accepts-the-double-quote-which-is-not-a-base92-letter) | `formats.base92` accepts the double quote, which is not a Base92 letter |
| [pyre-9](bugs/pyre.md#9-formatsascii85-and-a85s-reject-the-letter-z) | `formats.ascii85` and `a85s` reject the letter `z` |
| [pyre-10](bugs/pyre.md#10-the-wallet-patterns-tron-dot-and-xrp-use-all-letters-and-digits-instead-of-base58) | The wallet patterns `TRON`, `DOT` and `XRP` use all letters and digits instead of Base58 |
| [pyre-11](bugs/pyre.md#11-cpython-match-with-pos--endpos-finds-an-empty-match-behind-endpos-depending-on-the-pattern) | CPython: `match` with `pos > endpos` finds an empty match behind `endpos`, depending on the pattern |
| [pyre-12](bugs/pyre.md#12-cpython--in-multiline-mode-looks-at-the-byte-at-pos-when-pos--endpos) | CPython: `$` in MULTILINE mode looks at the byte at `pos` when `pos > endpos` |
| [pyre-13](bugs/pyre.md#13-cpython-b-does-not-match-in-an-empty-subject) | CPython: `\B` does not match in an empty subject |

## archives1

14 defects, details in [`bugs/archives1.md`](bugs/archives1.md).

| Id | Summary |
|----|---------|
| [archives1-1](bugs/archives1.md#1-a-next-header-beyond-the-data-with-a-zero-crc-raises-a-raw-eof-and-stops-the-search) | A next header beyond the data with a zero CRC raises a raw `EOF` and stops the search |
| [archives1-2](bugs/archives1.md#2-a-damaged-first-encrypted-file-makes-xt7z-discard-the-correct-common-password) | A damaged first encrypted file makes xt7z discard the correct common password |
| [archives1-1](bugs/archives1.md#1-rar-5-headers-extra-fields-are-parsed-past-the-end-of-the-header) | RAR 5 headers: extra fields are parsed past the end of the header |
| [archives1-2](bugs/archives1.md#2-archives-with-encrypted-headers-no-common-passwords-and-rar-5-ones-fail-silently) | Archives with encrypted headers: no common passwords, and RAR 5 ones fail silently |
| [archives1-3](bugs/archives1.md#3-recorded-vectors-depend-on-a-patched-list-of-common-passwords-not-a-defect-of-the-unit) | Recorded vectors depend on a patched list of common passwords (not a defect of the unit) |
| [archives1-1](bugs/archives1.md#1-the-post-processor-pcomp-never-sees-the-end-of-a-segment) | The post-processor (PCOMP) never sees the end of a segment |
| [archives1-2](bugs/archives1.md#2-compiled-zpaql-code-is-cached-across-blocks-with-different-programs) | Compiled ZPAQL code is cached across blocks with different programs |
| [archives1-3](bugs/archives1.md#3-hcomp-memory-m-h-r-is-not-cleared-at-the-start-of-a-block) | HCOMP memory (M, H, R) is not cleared at the start of a block |
| [archives1-4](bugs/archives1.md#4-zpaql-instructions-that-wrap-around-raise-instead) | ZPAQL instructions that wrap around raise instead |
| [archives1-5](bugs/archives1.md#5-cm-and-sse-index-their-tables-without-the-mask) | CM and SSE index their tables without the mask |
| [archives1-6](bugs/archives1.md#6-match-indexes-its-history-buffer-without-the-mask) | MATCH indexes its history buffer without the mask |
| [archives1-7](bugs/archives1.md#7-contexts-are-copied-with-a-slice-assignment-that-shrinks-the-array) | Contexts are copied with a slice assignment that shrinks the array |
| [archives1-8](bugs/archives1.md#8-icm-and-isse-contexts-are-not-reduced-to-32-bits) | ICM and ISSE contexts are not reduced to 32 bits |
| [archives1-9](bugs/archives1.md#9-a-large-fragment-id-fills-a-list-with-billions-of-entries) | A large fragment ID fills a list with billions of entries |

## archives2

11 defects, details in [`bugs/archives2.md`](bugs/archives2.md).

| Id | Summary |
|----|---------|
| [archives2-1](bugs/archives2.md#1-xtsim-every-installer-with-runtime-files-outside-a-cabinet-fails) | xtsim: every installer with runtime files outside a cabinet fails |
| [archives2-2](bugs/archives2.md#2-xtsim-offsets-found-through-the-stub-are-rebased-to-the-stub-not-to-the-strings) | xtsim: offsets found through the stub are rebased to the stub, not to the strings |
| [archives2-3](bugs/archives2.md#3-xtdmg-a-looping-chain-of-b-tree-leaves-runs-forever-and-exhausts-the-memory) | xtdmg: a looping chain of B-tree leaves runs forever and exhausts the memory |
| [archives2-4](bugs/archives2.md#4-xtdmg-file-dates-before-1970-are-lost-on-windows-only) | xtdmg: file dates before 1970 are lost on Windows only |
| [archives2-5](bugs/archives2.md#5-xtdmp-an-unknown-stream-type-below-0x10000-fails-the-whole-dump) | xtdmp: an unknown stream type below 0x10000 fails the whole dump |
| [archives2-6](bugs/archives2.md#6-xtdmp-huge-counts-in-the-header-or-the-module-list-never-finish) | xtdmp: huge counts in the header or the module list never finish |
| [archives2-7](bugs/archives2.md#7-xtdmp-the-time-stamp-is-read-from-the-field-reserved) | xtdmp: the time stamp is read from the field `Reserved` |
| [archives2-8](bugs/archives2.md#8-xtiso-a-rock-ridge-continuation-loop-runs-forever-and-exhausts-the-memory) | xtiso: a Rock Ridge continuation loop runs forever and exhausts the memory |
| [archives2-9](bugs/archives2.md#9-xtiso--s-forgets-the-el-torito-boot-images) | xtiso: `-s` forgets the El Torito boot images |
| [archives2-10](bugs/archives2.md#10-xtvhd-gpt-entry-tables-and-ntfs-compression-units-are-expanded-eagerly) | xtvhd: GPT entry tables and NTFS compression units are expanded eagerly |
| [archives2-11](bugs/archives2.md#11-xtrpa-the-memo-of-the-unpickler-depends-on-the-machine) | xtrpa: the memo of the unpickler depends on the machine |

## decompile

5 defects, details in [`bugs/decompile.md`](bugs/decompile.md).

| Id | Summary |
|----|---------|
| [decompile-1](bugs/decompile.md#1-spark_parser-reports-every-syntax-error-at-the-first-token) | spark_parser reports every syntax error at the first token |
| [decompile-2](bugs/decompile.md#2-decompile_buffer-names-the-wrong-decompiler-when-uncompyle6-is-missing) | `decompile_buffer` names the wrong decompiler when uncompyle6 is missing |
| [decompile-3](bugs/decompile.md#3-spark_parser-can-raise-keyerror-while-adding-an-earley-item-found-by-reading-not-observed) | `spark_parser` can raise `KeyError` while adding an Earley item (found by reading, not observed) |
| [decompile-4](bugs/decompile.md#4-decompile_buffer-fails-on-parse-errors-near-string-constants-with-characters-above-u00ff) | `decompile_buffer` fails on parse errors near string constants with characters above U+00FF |
| [decompile-5](bugs/decompile.md#5-bugs-found-by-the-porting-agents) | Bugs found by the porting agents |

## decompile_u6_scanner

6 defects, details in [`bugs/decompile_u6_scanner.md`](bugs/decompile_u6_scanner.md).

| Id | Summary |
|----|---------|
| [decompile_u6_scanner-1](bugs/decompile_u6_scanner.md#1-scanner2build_statement_indices--scanner3build_statement_indices-hang-on-a-jump-at-offset-0) | `Scanner2.build_statement_indices` / `Scanner3.build_statement_indices` hang on a jump at offset 0 |
| [decompile_u6_scanner-2](bugs/decompile_u6_scanner.md#2-other-loops-of-the-scanners-that-do-not-terminate-on-malformed-code-found-by-reading) | Other loops of the scanners that do not terminate on malformed code (found by reading) |
| [decompile_u6_scanner-3](bugs/decompile_u6_scanner.md#3-the-scanner-of-python-25-uses-the-opcodes-of-python-26) | The scanner of Python 2.5 uses the opcodes of Python 2.6 |
| [decompile_u6_scanner-4](bugs/decompile_u6_scanner.md#4-the-scanner-of-pypy-33-is-the-one-of-cpython-33) | The scanner of PyPy 3.3 is the one of CPython 3.3 |
| [decompile_u6_scanner-5](bugs/decompile_u6_scanner.md#5-xdis-findlabels-for-bytecode-before-36-reads-only-one-byte-of-the-argument) | xdis `findlabels` for bytecode before 3.6 reads only one byte of the argument |
| [decompile_u6_scanner-6](bugs/decompile_u6_scanner.md#6-dead-and-inconsistent-code-in-the-scanners-found-by-reading) | Dead and inconsistent code in the scanners (found by reading) |

## defu

3 defects, details in [`bugs/defu.md`](bugs/defu.md).

| Id | Summary |
|----|---------|
| [defu-1](bugs/defu.md#1-defu-fails-with-zerodivisionerror-on-empty-input) | `defu` fails with `ZeroDivisionError` on empty input |
| [defu-2](bugs/defu.md#2-defu-runs-the-powershell-and-javascript-pipelines-in-strict-mode-unlike-dps1-and-djs) | `defu` runs the PowerShell and JavaScript pipelines in strict mode, unlike `dps1` and `djs` |
| [defu-3](bugs/defu.md#3-documentation-of-defu-and-guess_language-describes-a-different-selection) | Documentation of `defu` and `guess_language` describes a different selection |

## disasm

4 defects, details in [`bugs/disasm.md`](bugs/disasm.md).

| Id | Summary |
|----|---------|
| [disasm-1](bugs/disasm.md#1-opc-and-asm-crash-on-empty-input) | `opc` and `asm` crash on empty input |
| [disasm-2](bugs/disasm.md#2-opc--c-is-documented-as-a-byte-count-but-is-an-instruction-count) | `opc -c` is documented as a byte count but is an instruction count |
| [disasm-3](bugs/disasm.md#3-negative-and-huge--c-values-wrap-around) | Negative and huge `-c` values wrap around |
| [disasm-4](bugs/disasm.md#4-dead-code-in-opc) | Dead code in `opc` |

## dotnet

12 defects, details in [`bugs/dotnet.md`](bugs/dotnet.md).

| Id | Summary |
|----|---------|
| [dotnet-1](bugs/dotnet.md#1-codepath-subtracts-the-image-base-from-a-relative-address-every-offset-maps-to-the-last-method) | `CodePath` subtracts the image base from a relative address: every offset maps to the last method |
| [dotnet-2](bugs/dotnet.md#2-arraytypesigname-writes-one-comma-less-than-the-rank-needs) | `ArrayTypeSig.name` writes one comma less than the rank needs |
| [dotnet-3](bugs/dotnet.md#3-characters-are-read-as-one-byte-read_char-in-binaryformatter-streams-and-resources) | Characters are read as one byte (`read_char`) in BinaryFormatter streams and resources |
| [dotnet-4](bugs/dotnet.md#4-cil-arguments-of-ldcr8-crash-the-disassembler-output-ldcr4-shows-the-bits-as-an-integer) | CIL arguments of `ldc.r8` crash the disassembler output; `ldc.r4` shows the bits as an integer |
| [dotnet-5](bugs/dotnet.md#5-dnds-fails-on-every-stream-that-contains-a-timespan) | `dnds` fails on every stream that contains a TimeSpan |
| [dotnet-6](bugs/dotnet.md#6-buffer_contains-misses-needles-of-257-to-512-bytes-in-a-read-only-memoryview) | `buffer_contains` misses needles of 257 to 512 bytes in a read-only memoryview |
| [dotnet-7](bugs/dotnet.md#7-dnfields-ignores-the-getbytes-check-for-the-first-memberref) | `dnfields` ignores the `GetBytes` check for the first MemberRef |
| [dotnet-8](bugs/dotnet.md#8-dnasm-crashes-on-meta-variables-whose-name-starts-with-t-and-a-hex-digit) | `dnasm` crashes on meta variables whose name starts with `t` and a hex digit |
| [dotnet-9](bugs/dotnet.md#9-index-errors-in-dnarrays-dnfields-and-dncode-on-odd-tokens) | Index errors in `dnarrays`, `dnfields` and `dncode` on odd tokens |
| [dotnet-10](bugs/dotnet.md#10-datetime-values-of-kind-local-depend-on-the-time-zone-of-the-machine) | `DateTime` values of kind Local depend on the time zone of the machine |
| [dotnet-11](bugs/dotnet.md#11-the-output-of-dnds-for-deeply-nested-streams-depends-on-the-python-stack-depth) | The output of `dnds` for deeply nested streams depends on the Python stack depth |
| [dotnet-12](bugs/dotnet.md#12-the-size-of-a-resource-entry-assumes-a-type-code-of-one-byte) | The size of a resource entry assumes a type code of one byte |

## emulator

5 defects, details in [`bugs/emulator.md`](bugs/emulator.md).

| Id | Summary |
|----|---------|
| [emulator-1](bugs/emulator.md#1-vstacks-stack-cookie-filter-compares-against-a-value-that-unicorn-never-provides) | vstack's stack cookie filter compares against a value that unicorn never provides |
| [emulator-2](bugs/emulator.md#2-vstack-fails-with-a-typeerror-for-a-wait-range-without-a-lower-or-upper-bound) | vstack fails with a TypeError for a wait range without a lower or upper bound |
| [emulator-3](bugs/emulator.md#3-vcall-maps-memory-on-a-fetch-from-unmapped-memory-which-crashes-unicorn) | vcall maps memory on a fetch from unmapped memory, which crashes unicorn |
| [emulator-4](bugs/emulator.md#4-unicorn-aborts-the-process-for-a-locked-bit-test-of-a-register) | unicorn aborts the process for a locked bit test of a register |
| [emulator-5](bugs/emulator.md#5-typo-in-a-warning-of-vstack) | Typo in a warning of vstack |

## emulator2

11 defects, details in [`bugs/emulator2.md`](bugs/emulator2.md).

| Id | Summary |
|----|---------|
| [emulator2-1](bugs/emulator2.md#1-pcmpestripcmpestrm-with-a-length-of-0x80000000-crash-the-process) | PCMPESTRI/PCMPESTRM with a length of 0x80000000 crash the process |
| [emulator2-2](bugs/emulator2.md#2-rdrand-and-rdseed-always-return-0x1e27_0000_0026-in-the-windows-build) | RDRAND and RDSEED always return 0x1E27_0000_0026 in the Windows build |
| [emulator2-3](bugs/emulator2.md#3-fprem1-rounds-the-quotient-half-away-from-zero-in-the-windows-build) | FPREM1 rounds the quotient half away from zero in the Windows build |
| [emulator2-4](bugs/emulator2.md#4-mxcsrfz-changes-the-x87-unit-sse-ignores-it-and-mxcsr-never-receives-exception-flags) | MXCSR.FZ changes the x87 unit, SSE ignores it, and MXCSR never receives exception flags |
| [emulator2-5](bugs/emulator2.md#5-bextr-and-bzhi-clamp-lengths-and-indices-to-3163-instead-of-3264) | BEXTR and BZHI clamp lengths and indices to 31/63 instead of 32/64 |
| [emulator2-6](bugs/emulator2.md#6-32-bit-bmi-operations-see-the-whole-64-bit-source-register) | 32 bit BMI operations see the whole 64 bit source register |
| [emulator2-7](bugs/emulator2.md#7-vex-in-32-bit-mode-reaches-r8-to-r15) | VEX in 32 bit mode reaches R8 to R15 |
| [emulator2-8](bugs/emulator2.md#8-mmx-registers-8-to-15-of-ssse3-instructions-with-rexr-address-other-cpu-state) | MMX registers 8 to 15 of SSSE3 instructions with REX.R address other CPU state |
| [emulator2-9](bugs/emulator2.md#9-data-breakpoints-of-dr7-have-no-effect-icebp-is-an-invalid-instruction) | Data breakpoints of DR7 have no effect; ICEBP is an invalid instruction |
| [emulator2-10](bugs/emulator2.md#10-group-17-blsrblsmskblsi-writes-cc_src-before-it-rejects-the-reg-field) | Group 17 (BLSR/BLSMSK/BLSI) writes CC_SRC before it rejects the reg field |
| [emulator2-11](bugs/emulator2.md#11-the-transcendental-x87-instructions-depend-on-the-host-c-library) | The transcendental x87 instructions depend on the host C library |

## executable

22 defects, details in [`bugs/executable.md`](bugs/executable.md).

| Id | Summary |
|----|---------|
| [executable-1](bugs/executable.md#1-synthesized-sections-take-their-virtual-address-from-the-file-start-not-from-the-section-below) | Synthesized sections take their virtual address from the file start, not from the section below |
| [executable-2](bugs/executable.md#2-rebasing-relocations-reads-the-size-in-bits-as-a-number-of-bytes) | Rebasing relocations reads the size in bits as a number of bytes |
| [executable-3](bugs/executable.md#3-pecdb-clears-every-dll-characteristic-except-force_integrity) | `pecdb` clears every DLL characteristic except FORCE_INTEGRITY |
| [executable-4](bugs/executable.md#4-pedebloat-moves-structures-to-the-wrong-file-offset-after-trimming) | `pedebloat` moves structures to the wrong file offset after trimming |
| [executable-5](bugs/executable.md#5-peoverlay-returns-the-digital-signature-by-default-and---cert-alone-does-nothing) | `peoverlay` returns the digital signature by default, and `--cert` alone does nothing |
| [executable-6](bugs/executable.md#6-pesig-fails-with-attributeerror-when-lief-never-read-the-data-directories) | `pesig` fails with `AttributeError` when LIEF never read the data directories |
| [executable-7](bugs/executable.md#7-pesig-fails-with-structerror-when-the-certificate-table-lies-beyond-the-end-of-the-file) | `pesig` fails with `struct.error` when the certificate table lies beyond the end of the file |
| [executable-8](bugs/executable.md#8-pestrip-has-a-fall-through-that-returns-nothing) | `pestrip` has a fall-through that returns nothing |
| [executable-9](bugs/executable.md#9-imphash-returns-an-empty-digest-for-files-without-imports) | `imphash` returns an empty digest for files without imports |
| [executable-10](bugs/executable.md#10-import-and-delay-import-time-stamps-are-keyed-by-the-file-extension-only) | Import and delay import time stamps are keyed by the file extension only |
| [executable-11](bugs/executable.md#11-filesubtype-of-the-version-resource-is-never-shown) | `FileSubType` of the version resource is never shown |
| [executable-12](bugs/executable.md#12-the-header-category-is-lost-when-the-data-directories-could-not-be-read) | The `Header` category is lost when the data directories could not be read |
| [executable-13](bugs/executable.md#13-with--t-the-header-category-is-lost-for-an-empty-or-an-unknown-rich-header) | With `-t`, the `Header` category is lost for an empty or an unknown Rich header |
| [executable-14](bugs/executable.md#14-the-version-category-is-lost-when-the-icon-group-names-no-existing-icon) | The `Version` category is lost when the icon group names no existing icon |
| [executable-15](bugs/executable.md#15-language-and-charset-look-up-the-wrong-numbers) | `Language` and `Charset` look up the wrong numbers |
| [executable-16](bugs/executable.md#16-one-string-with-a-lone-surrogate-drops-the-whole-version-information) | One string with a lone surrogate drops the whole version information |
| [executable-17](bugs/executable.md#17-lief-the-header-of-a-second-string-table-becomes-a-version-string) | (LIEF) The header of a second string table becomes a version string |
| [executable-18](bugs/executable.md#18-fat-mach-o-files-can-never-be-loaded-as-executables) | Fat Mach-O files can never be loaded as executables |
| [executable-19](bugs/executable.md#19-machometa-fails-on-entitlements-with-data-or-a-binary-plist-with-a-uid) | `machometa` fails on entitlements with `<data>` (or a binary plist with a UID) |
| [executable-20](bugs/executable.md#20-machometa-fails-when-an-undefined-symbol-has-a-name-that-is-not-utf-8) | `machometa` fails when an undefined symbol has a name that is not UTF-8 |
| [executable-21](bugs/executable.md#21-machometa-drops-a-whole-section-for-one-value-that-lief-cannot-name) | `machometa` drops a whole section for one value that LIEF cannot name |
| [executable-22](bugs/executable.md#22-machometa-the-key-filesetname-is-dead-code) | `machometa`: the key `FilesetName` is dead code |

## extract

52 defects, details in [`bugs/extract.md`](bugs/extract.md).

| Id | Summary |
|----|---------|
| [extract-1](bugs/extract.md#1-path-patterns-with-one-level-of-fuzziness--z-are-case-sensitive) | Path patterns with one level of fuzziness (`-z`) are case-sensitive |
| [extract-2](bugs/extract.md#2--d--digest-of-every-jsonencoderunit-always-fails) | `-d/--digest` of every `JSONEncoderUnit` always fails |
| [extract-3](bugs/extract.md#3-msgpack-reports-a-partial-result-for-every-input-with-more-than-one-item) | `msgpack` reports a partial result for every input with more than one item |
| [extract-4](bugs/extract.md#4-xtxml-emits-random-uuids-in-place-of-references-to-undeclared-entities) | `xtxml` emits random UUIDs in place of references to undeclared entities |
| [extract-5](bugs/extract.md#5-xtxml-returns-unformatted-xml-with-foreign-text-for-an-element-that-is-followed-by-text) | `xtxml` returns unformatted XML with foreign text for an element that is followed by text |
| [extract-6](bugs/extract.md#6-a-format-expression-that-names-a-missing-variable-evaluates-to-a-python-builtin) | A format expression that names a missing variable evaluates to a Python builtin |
| [extract-7](bugs/extract.md#7-cbor-uses-the-address-of-an-internal-object-as-a-json-key) | `cbor` uses the address of an internal object as a JSON key |
| [extract-8](bugs/extract.md#8-_normalize_val-of-xmltopathextractorunit-does-not-replace-backslashes) | `_normalize_val` of `XMLToPathExtractorUnit` does not replace backslashes |
| [extract-9](bugs/extract.md#9-xtcpio-extracts-nothing-from-an-archive-without-trailer) | `xtcpio` extracts nothing from an archive without trailer |
| [extract-10](bugs/extract.md#10-read_terminated_array-reports-a-negative-size) | `read_terminated_array` reports a negative size |
| [extract-11](bugs/extract.md#11-a-regular-expression-path-pattern-with-inline-global-flags-is-rejected) | A regular expression path pattern with inline global flags is rejected |
| [extract-12](bugs/extract.md#12-xtsim--without-redotall-on-binary-data-misses-installers-whose-footer-or-stub-contains-the-byte-0x0a) | xtsim: `.` without `re.DOTALL` on binary data misses installers whose footer or stub contains the byte 0x0A |
| [extract-13](bugs/extract.md#13-xt7z-xtrar-xtmsi-xtnuitka-handles-raises-for-a-truncated-pe-file-instead-of-answering) | xt7z, xtrar, xtmsi, xtnuitka: `handles` raises for a truncated PE file instead of answering |
| [extract-14](bugs/extract.md#14-intintervalunionaddi-shrinks-the-union-when-a-new-interval-swallows-an-existing-one) | `IntIntervalUnion.addi` shrinks the union when a new interval swallows an existing one |
| [extract-15](bugs/extract.md#15-an-empty-zip-archive-cannot-be-read) | An empty ZIP archive cannot be read |
| [extract-16](bugs/extract.md#16-empty-stored-entries-swallow-everything-up-to-the-next-pkx07x08-in-the-file) | Empty stored entries swallow everything up to the next `PK\x07\x08` in the file |
| [extract-17](bugs/extract.md#17-pkx05x06-behind-the-real-end-of-central-directory-breaks-the-archive) | `PK\x05\x06` behind the real end of central directory breaks the archive |
| [extract-18](bugs/extract.md#18-the-64-bit-or-not-retry-always-keeps-the-second-attempt) | The "64-bit or not" retry always keeps the second attempt |
| [extract-19](bugs/extract.md#19-data-descriptor-search-re-reads-from-the-wrong-offset-for-encrypted-records) | Data descriptor search re-reads from the wrong offset for encrypted records |
| [extract-20](bugs/extract.md#20-strong-encryption-with-rc4-nameerror-when-a-derived-key-is-reused) | Strong encryption with RC4: `NameError` when a derived key is reused |
| [extract-21](bugs/extract.md#21-winzip-aes-with-a-version-above-3-decrypts-with-a-random-nonce) | WinZip AES with a version above 3 decrypts with a random nonce |
| [extract-22](bugs/extract.md#22-a-member-with-a-negative-size-makes-the-unit-run-forever) | A member with a negative size makes the unit run forever |
| [extract-23](bugs/extract.md#23-damaged-data-behind-a-stray-ustar-is-an-empty-archive-not-an-error) | Damaged data behind a stray `ustar` is an empty archive, not an error |
| [extract-24](bugs/extract.md#24-only-the-first-ustar-in-the-input-is-tried) | Only the first `ustar` in the input is tried |
| [extract-25](bugs/extract.md#25-a-name-that-is-not-utf-8-ends-the-unit-when-its-item-is-emitted) | A name that is not UTF-8 ends the unit when its item is emitted |
| [extract-26](bugs/extract.md#26-one-member-with-a-time-that-the-platform-cannot-convert-makes-the-unit-fail) | One member with a time that the platform cannot convert makes the unit fail |
| [extract-27](bugs/extract.md#27-nothing-is-extracted-from-an-archive-whose-last-member-is-cut-off) | Nothing is extracted from an archive whose last member is cut off |
| [extract-28](bugs/extract.md#28-hard-links-are-not-extracted-although-tarfile-can-read-them) | Hard links are not extracted although `tarfile` can read them |
| [extract-29](bugs/extract.md#29-zeros-with-one-other-byte-are-an-empty-archive) | Zeros with one other byte are an empty archive |
| [extract-30](bugs/extract.md#30-a-bzip2-archive-that-is-cut-off-behind-a-block-loses-the-data-of-that-block) | A bzip2 archive that is cut off behind a block loses the data of that block |
| [extract-31](bugs/extract.md#31-text-at-the-end-of-the-input-is-lost-including-the-whole-content-of-an-unterminated-script) | Text at the end of the input is lost, including the whole content of an unterminated script |
| [extract-32](bugs/extract.md#32-only-the-elements-below-the-last-open-element-are-numbered) | Only the elements below the last open element are numbered |
| [extract-33](bugs/extract.md#33-the-option--f-has-no-effect-and-the-forced-format-tag-never-formats-the-tag) | The option `-f` has no effect, and the forced format `{tag}` never formats the tag |
| [extract-34](bugs/extract.md#34-the-paths-depend-on-whitespace-in-front-of-html) | The paths depend on whitespace in front of `<html>` |
| [extract-35](bugs/extract.md#35-text-in-front-of-the-first-tag-on-the-first-line-becomes-part-of-that-tag-with--o) | Text in front of the first tag on the first line becomes part of that tag with `-o` |
| [extract-36](bugs/extract.md#36-void-elements-are-given-an-end-tag-and-wbr-is-not-known-as-one) | Void elements are given an end tag, and `wbr` is not known as one |
| [extract-37](bugs/extract.md#37-comments-the-doctype-processing-instructions-and-marked-sections-vanish-from-the-output) | Comments, the doctype, processing instructions and marked sections vanish from the output |
| [extract-38](bugs/extract.md#38-a-document-with-elements-nested-deeper-than-494-levels-makes-the-unit-fail) | A document with elements nested deeper than 494 levels makes the unit fail |
| [extract-39](bugs/extract.md#39--that-does-not-begin-a-known-marked-section-makes-the-unit-fail) | `<![` that does not begin a known marked section makes the unit fail |
| [extract-40](bugs/extract.md#40--a-fails-for-attributes-that-are-named-like-a-parameter-of-an-internal-function) | `-a` fails for attributes that are named like a parameter of an internal function |
| [extract-41](bugs/extract.md#41-smaller-oddities) | Smaller oddities |
| [extract-42](bugs/extract.md#42-csv-fails-on-a-cell-that-consists-of-digits-which-int-does-not-accept) | `csv` fails on a cell that consists of digits which `int` does not accept |
| [extract-43](bugs/extract.md#43-csv-reports-generator-raised-stopiteration-for-an-empty-input) | `csv` reports "generator raised StopIteration" for an empty input |
| [extract-44](bugs/extract.md#44-csv-changes-line-ends-inside-of-quoted-fields) | `csv` changes line ends inside of quoted fields |
| [extract-45](bugs/extract.md#45-csv-keeps-a-byte-order-mark-as-part-of-the-first-column-name) | `csv` keeps a byte order mark as part of the first column name |
| [extract-46](bugs/extract.md#46-csv-isodate-truncates-cells-that-only-start-like-a-date) | `csv` (`isodate`) truncates cells that only start like a date |
| [extract-47](bugs/extract.md#47-csv--r-accepts-rows-that-are-no-objects-and-then-fails-or-writes-empty-lines) | `csv -R` accepts rows that are no objects and then fails or writes empty lines |
| [extract-48](bugs/extract.md#48-plist-cannot-convert-property-lists-with-uids-all-keyed-archives) | `plist` cannot convert property lists with UIDs (all keyed archives) |
| [extract-49](bugs/extract.md#49-plist-expands-shared-objects-of-a-binary-property-list-without-bound) | `plist` expands shared objects of a binary property list without bound |
| [extract-50](bugs/extract.md#50-hexload-chooses-between-columns-of-equal-width-by-the-iteration-order-of-a-set) | `hexload` chooses between columns of equal width by the iteration order of a set |
| [extract-51](bugs/extract.md#51-hexload-shows-the-wrong-line-and-the-whole-output-in-its-preview-warning) | `hexload` shows the wrong line and the whole output in its preview warning |
| [extract-52](bugs/extract.md#52-hexload-fails-on-white-space-that-its-own-pattern-accepts) | `hexload` fails on white space that its own pattern accepts |

## formats1

6 defects, details in [`bugs/formats1.md`](bugs/formats1.md).

| Id | Summary |
|----|---------|
| [formats1-1](bugs/formats1.md#1-dsphp-an-object-used-as-an-array-key-becomes-its-memory-address) | `dsphp`: an object used as an array key becomes its memory address |
| [formats1-2](bugs/formats1.md#2-dsphp-and-pbuf-the-nesting-limit-is-pythons-recursion-limit) | `dsphp` and `pbuf`: the nesting limit is Python's recursion limit |
| [formats1-3](bugs/formats1.md#3-swf-a-rectangle-with-zero-bits-per-value-raises-negative-shift-count) | `swf`: a rectangle with zero bits per value raises "negative shift count" |
| [formats1-4](bugs/formats1.md#4-swf-lzma-compressed-files-zws-lose-the-last-five-bytes-of-their-data) | `swf`: LZMA-compressed files (`ZWS`) lose the last five bytes of their data |
| [formats1-5](bugs/formats1.md#5-httprequest-get-parameters-are-never-extracted) | `httprequest`: GET parameters are never extracted |
| [formats1-6](bugs/formats1.md#6-dsstore-a-bookmark-whose-table-of-contents-points-to-itself-hangs) | `dsstore`: a bookmark whose table of contents points to itself hangs |

## formats2

19 defects, details in [`bugs/formats2.md`](bugs/formats2.md).

| Id | Summary |
|----|---------|
| [formats2-1](bugs/formats2.md#1-pkcs7sig-and-pemeta-crash-when-a-location-attribute-of-the-signer-is-not-a-string) | `pkcs7sig` (and `pemeta`) crash when a location attribute of the signer is not a string |
| [formats2-2](bugs/formats2.md#2-an-ec-certificate-can-carry-a-key-of-another-curve-and-signatures-by-it-verify) | An EC certificate can carry a key of another curve, and signatures by it verify |
| [formats2-3](bugs/formats2.md#3-dead-code-in-refinerylibasn1cms) | Dead code in `refinery.lib.asn1.cms` |
| [formats2-4](bugs/formats2.md#4-known-asn1--d-unit-fails-for-every-byte-string-that-is-not-utf-8) | Known: `asn1 -d <unit>` fails for every byte string that is not UTF-8 |
| [formats2-5](bugs/formats2.md#5-relative-multi-component-path-patterns-find-nothing-in-a-hive) | Relative multi-component path patterns find nothing in a hive |
| [formats2-6](bugs/formats2.md#6-winreghandles-rejects-registry-exports-in-utf-16-the-format-regedit-writes) | `winreg.handles` rejects registry exports in UTF-16, the format regedit writes |
| [formats2-7](bugs/formats2.md#7-a-hive-with-a-cyclic-subkey-list-crashes-with-recursionerror) | A hive with a cyclic subkey list crashes with RecursionError |
| [formats2-8](bugs/formats2.md#8-resident-reg_dword_big_endian-and-reg_multi_sz-data-is-read-wrongly-python-registry) | Resident REG_DWORD_BIG_ENDIAN and REG_MULTI_SZ data is read wrongly (python-registry) |
| [formats2-9](bugs/formats2.md#9-a-dword-with-a-sign-in-a-registry-export-becomes-0x-1) | A DWORD with a sign in a registry export becomes `0x-1` |
| [formats2-10](bugs/formats2.md#10-a-loop-in-the-string-hash-table-of-a-chunk-hangs-the-unit) | A loop in the string hash table of a chunk hangs the unit |
| [formats2-11](bugs/formats2.md#11-a-loop-in-the-template-hash-table-of-a-chunk-hangs-the-unit) | A loop in the template hash table of a chunk hangs the unit |
| [formats2-12](bugs/formats2.md#12-a-string-array-type-0x81-that-ends-in-an-odd-non-nul-byte-hangs-the-unit) | A string array (type 0x81) that ends in an odd non-NUL byte hangs the unit |
| [formats2-13](bugs/formats2.md#13-the-string-array-parser-drops-and-misplaces-strings) | The string array parser drops and misplaces strings |
| [formats2-14](bugs/formats2.md#14-an-inline-value-of-type-null-crashes-every-record-that-uses-the-template) | An inline value of type NULL crashes every record that uses the template |
| [formats2-15](bugs/formats2.md#15-cdata-sections-read-the-wrong-number-of-characters) | CDATA sections read the wrong number of characters |
| [formats2-16](bugs/formats2.md#16-character-references-are-dropped-entity-references-are-double-escaped) | Character references are dropped, entity references are double escaped |
| [formats2-17](bugs/formats2.md#17-element-names-are-written-without-escaping-or-validation) | Element names are written without escaping or validation |
| [formats2-18](bugs/formats2.md#18-filetime-values-render-as-0001-01-01-depending-on-the-platform) | FILETIME values render as 0001-01-01 depending on the platform |
| [formats2-19](bugs/formats2.md#19-one-damaged-record-ends-the-extraction-of-the-whole-file) | One damaged record ends the extraction of the whole file |

## formats3

8 defects, details in [`bugs/formats3.md`](bugs/formats3.md).

| Id | Summary |
|----|---------|
| [formats3-1](bugs/formats3.md#1-a3x-emits-the-records-of-truncated-scripts-in-an-order-that-depends-on-the-hash-seed) | `a3x` emits the records of truncated scripts in an order that depends on the hash seed |
| [formats3-2](bugs/formats3.md#2-a3x--a3xs-an-empty-token-in-front-of--or--crashes-the-decompiler) | `a3x` / `a3xs`: an empty token in front of `(` or `[` crashes the decompiler |
| [formats3-3](bugs/formats3.md#3-a3x-a-script-without-lines-gives-no-file-at-all) | `a3x`: a script without lines gives no file at all |
| [formats3-4](bugs/formats3.md#4-a3x_decompress-cython-reads-the-size-field-without-bounds-checks) | `a3x_decompress` (Cython) reads the size field without bounds checks |
| [formats3-5](bugs/formats3.md#5-png-a-ztxt-chunk-that-ends-right-after-the-keyword-crashes-the-unit) | `png`: a `zTXt` chunk that ends right after the keyword crashes the unit |
| [formats3-6](bugs/formats3.md#6-dsjava-integer-and-boolean-arrays-with-small-values-become-strings) | `dsjava`: integer and boolean arrays with small values become strings |
| [formats3-7](bugs/formats3.md#7-dsjava-maps-with-keys-that-are-not-strings-sets-of-collections-and-javatime-values-crash) | `dsjava`: maps with keys that are not strings, sets of collections and `java.time` values crash |
| [formats3-8](bugs/formats3.md#8-dsjava-javaobj-py3-modified-utf-8-rejects-valid-three-byte-sequences-that-begin-with-0xed) | `dsjava` (javaobj-py3): modified UTF-8 rejects valid three-byte sequences that begin with 0xED |

## hl

4 defects, details in [`bugs/hl.md`](bugs/hl.md).

| Id | Summary |
|----|---------|
| [hl-1](bugs/hl.md#1-hl--s--style-has-no-effect) | `hl -s/--style` has no effect |
| [hl-2](bugs/hl.md#2-hlg--l-and-hl--g--l-always-fail) | `hlg -l` and `hl -G -l` always fail |
| [hl-3](bugs/hl.md#3-the-name-completion-is-not-applied-to-guessed-language-names) | The name completion is not applied to guessed language names |
| [hl-4](bugs/hl.md#4-the-decoding-of-non-utf-8-input-depends-on-the-locale) | The decoding of non-UTF-8 input depends on the locale |

## id

15 defects, details in [`bugs/id.md`](bugs/id.md).

| Id | Summary |
|----|---------|
| [id-1](bugs/id.md#1-64-bit-little-endian-elf-files-are-reported-as-big-endian) | 64-bit little endian ELF files are reported as big endian |
| [id-2](bugs/id.md#2-64-bit-little-endian-mach-o-files-are-reported-as-big-endian) | 64-bit little endian Mach-O files are reported as big endian |
| [id-3](bugs/id.md#3-universal-fat-mach-o-binaries-are-not-recognized-their-header-is-read-in-the-wrong-byte-order) | Universal (fat) Mach-O binaries are not recognized; their header is read in the wrong byte order |
| [id-4](bugs/id.md#4-truncated-pe-ico-jpeg-and-net-serialization-headers-raise-instead-of-returning-none) | Truncated PE, ICO, JPEG and .NET serialization headers raise instead of returning None |
| [id-5](bugs/id.md#5-get_compression_type-keeps-a-shortened-view-after-a-failed-entropy-check) | get_compression_type keeps a shortened view after a failed entropy check |
| [id-6](bugs/id.md#6-the-mpeg-transport-stream-check-reads-the-last-byte-of-the-buffer) | The MPEG transport stream check reads the last byte of the buffer |
| [id-7](bugs/id.md#7-is_likely_xml-is_likely_htm-and-is_likely_plist-raise-typeerror-for-utf-16-and-utf-32-text) | is_likely_xml, is_likely_htm and is_likely_plist raise TypeError for UTF-16 and UTF-32 text |
| [id-8](bugs/id.md#8-the-marker-__substg10_-for-outlook-messages-is-misspelled-by-octal-escapes-and-never-matches) | The marker `__substg1.0_` for Outlook messages is misspelled by octal escapes and never matches |
| [id-9](bugs/id.md#9-buffer_offset-does-not-find-needles-of-257-to-512-bytes-in-a-memoryview-and-longer-ones-only-by-luck) | buffer_offset does not find needles of 257 to 512 bytes in a memoryview, and longer ones only by luck |
| [id-10](bugs/id.md#10-the-default-mime-type-is-misspelled-applicationocet-stream) | The default mime type is misspelled `application/ocet-stream` |
| [id-11](bugs/id.md#11-the-mime-types-of-the-two-registry-formats-are-swapped) | The mime types of the two registry formats are swapped |
| [id-12](bugs/id.md#12-filetypemap-has-misspelled-keys-that-the-magic-database-never-returns) | FileTypeMap has misspelled keys that the magic database never returns |
| [id-13](bugs/id.md#13-pycmagicpattern-has-an-empty-alternative-and-matches-a-bare-cr-lf) | PycMagicPattern has an empty alternative and matches a bare CR LF |
| [id-14](bugs/id.md#14-xz-streams-are-reported-as-lzma-the-entry-for-xz-is-unreachable) | XZ streams are reported as LZMA; the entry for XZ is unreachable |
| [id-15](bugs/id.md#15-mp4-files-of-the-brand-isom-are-reported-as-mpeg-video) | MP4 files of the brand `isom` are reported as MPEG video |

## idb

8 defects, details in [`bugs/idb.md`](bugs/idb.md).

| Id | Summary |
|----|---------|
| [idb-1](bugs/idb.md#1-the-unit-silences-its-own-logger-including-its-failure-reports) | The unit silences its own logger, including its failure reports |
| [idb-2](bugs/idb.md#2-as_int--as_uint-return-a-runtimeerror-instead-of-raising-it) | `as_int` / `as_uint` return a `RuntimeError` instead of raising it |
| [idb-3](bugs/idb.md#3-the-unit-requires-a-til-section-and-a--structs-netnode) | The unit requires a TIL section and a `$ structs` netnode |
| [idb-4](bugs/idb.md#4-a-damaged-root-value-crashes-the-unit-instead-of-being-skipped) | A damaged root value crashes the unit instead of being skipped |
| [idb-5](bugs/idb.md#5-two-different-values-are-written-to-the-key-version) | Two different values are written to the key `version` |
| [idb-6](bugs/idb.md#6-compressed-til-buckets-always-fail) | Compressed TIL buckets always fail |
| [idb-7](bugs/idb.md#7-type-deserialisation-errors-that-are-not-overflowerror-abort-the-database) | Type deserialisation errors that are not `OverflowError` abort the database |
| [idb-8](bugs/idb.md#8-hangs-on-damaged-b-trees-and-typedef-cycles) | Hangs on damaged B-trees and typedef cycles |

## image

4 defects, details in [`bugs/image.md`](bugs/image.md).

| Id | Summary |
|----|---------|
| [image-1](bugs/image.md#1-imgdb-emits-only-the-last-row-of-images-with-colour-tuples) | `imgdb` emits only the last row of images with colour tuples |
| [image-2](bugs/image.md#2-qr-reader-off-by-one-in-the-light-reference-shade) | QR reader: off-by-one in the light reference shade |
| [image-3](bugs/image.md#3-qr-reader-hashes-used-as-identities-of-candidates) | QR reader: hashes used as identities of candidates |
| [image-4](bugs/image.md#4-qr-reader-possible-division-by-zero-in-placementat) | QR reader: possible division by zero in `Placement.at` |

## inno

7 defects, details in [`bugs/inno.md`](bugs/inno.md).

| Id | Summary |
|----|---------|
| [inno-1](bugs/inno.md#1-installers-before-400-except-isx-ones-can-never-be-parsed) | Installers before 4.0.0 (except ISX ones) can never be parsed |
| [inno-2](bugs/inno.md#2-the-legacy-version-identifier-ignores-the-bit-width) | The legacy version identifier ignores the bit width |
| [inno-3](bugs/inno.md#3-the-compression-method-of-425-is-converted-like-that-of-older-versions) | The compression method of 4.2.5 is converted like that of older versions |
| [inno-4](bugs/inno.md#4-method--compressionmethodlzma1-and-version--4-1-5-is-never-true) | `method == CompressionMethod.LZMA1 and version == (4, 1, 5)` is never true |
| [inno-5](bugs/inno.md#5-caseinsensitivedict__delitem__-always-raises-and-__setitem__-keeps-old-spellings) | `CaseInsensitiveDict.__delitem__` always raises and `__setitem__` keeps old spellings |
| [inno-6](bugs/inno.md#6-tsetupldroffsettablefindinbinary-lets-reading-errors-escape) | `TSetupLdrOffsetTable.FindInBinary` lets reading errors escape |
| [inno-7](bugs/inno.md#7-_read_ascii-reads-the-length-of-the-license-for-all-three-texts-12x) | `_read_ascii` reads the length of the license for all three texts (1.2.x) |

## inno_C

6 defects, details in [`bugs/inno_C.md`](bugs/inno_C.md).

| Id | Summary |
|----|---------|
| [inno_C-1](bugs/inno_C.md#1-chunks-of-installers-before-425-are-never-decompressed) | Chunks of installers before 4.2.5 are never decompressed |
| [inno_C-2](bugs/inno_C.md#2-data-entries-before-401-have-no-offset-xtinno-fails-for-400-and-every-isx-installer) | Data entries before 4.0.1 have no `Offset`; `xtinno` fails for 4.0.0 and every ISX installer |
| [inno_C-3](bugs/inno_C.md#3-legacy-headers-make-the-parser-start-32-bytes-before-the-setup-data) | Legacy headers make the parser start 32 bytes before the setup data |
| [inno_C-4](bugs/inno_C.md#4-the-call-filter-before-520-subtracts-a-constant-instead-of-the-position) | The call filter before 5.2.0 subtracts a constant instead of the position |
| [inno_C-5](bugs/inno_C.md#5-the-emulator-cannot-index-a-string-si) | The emulator cannot index a string (`S[I]`) |
| [inno_C-6](bugs/inno_C.md#6-a-script-function-without-a-declaration-crashes-the-emulator) | A script function without a declaration crashes the emulator |

## inno_D

3 defects, details in [`bugs/inno_D.md`](bugs/inno_D.md).

| Id | Summary |
|----|---------|
| [inno_D-1](bugs/inno_D.md#1-a-variant-string-with-an-exponent-of-only-zeros-crashes-every-numeric-conversion) | A Variant string with an exponent of only zeros crashes every numeric conversion |
| [inno_D-2](bugs/inno_D.md#2-shortest-raises-valueerror-for-an-exact-value-that-is-not-an-extended) | `shortest` raises `ValueError` for an exact value that is not an Extended |
| [inno_D-3](bugs/inno_D.md#3-ole_number-reads-non-ascii-digits-after-h-and-o) | `ole_number` reads non-ASCII digits after `&H` and `&O` |

## inno_E1

2 defects, details in [`bugs/inno_E1.md`](bugs/inno_E1.md).

| Id | Summary |
|----|---------|
| [inno_E1-1](bugs/inno_E1.md#1-a-negative-index-into-a-wizard-check-list-crashes-with-unboundlocalerror) | A negative index into a wizard check list crashes with `UnboundLocalError` |
| [inno_E1-2](bugs/inno_E1.md#2-notes-not-defects) | Notes (not defects) |

## inno_E2A

5 defects, details in [`bugs/inno_E2A.md`](bugs/inno_E2A.md).

| Id | Summary |
|----|---------|
| [inno_E2A-1](bugs/inno_E2A.md#1-delete-insert-and-copy-read-an-index-below-1-as-an-index-from-the-end) | `Delete`, `Insert` and `Copy` read an index below 1 as an index from the end |
| [inno_E2A-2](bugs/inno_E2A.md#2-push-puts-a-plain-value-on-the-data-stack) | `Push` puts a plain value on the data stack |
| [inno_E2A-3](bugs/inno_E2A.md#3-indexing-a-string-variable-in-an-operand-returns-a-character-not-a-variable) | Indexing a string variable in an operand returns a character, not a variable |
| [inno_E2A-4](bugs/inno_E2A.md#4-the-depth-of-nested-runs-depends-on-pythons-recursion-limit) | The depth of nested runs depends on Python's recursion limit |
| [inno_E2A-5](bugs/inno_E2A.md#5-the-time-budget-is-processor-time) | The time budget is processor time |

## inno_I

5 defects, details in [`bugs/inno_I.md`](bugs/inno_I.md).

| Id | Summary |
|----|---------|
| [inno_I-1](bugs/inno_I.md#1-a-documented-function-with-an-untyped-parameter-crashes-the-parser) | A documented function with an untyped parameter crashes the parser |
| [inno_I-2](bugs/inno_I.md#2-the-order-of-the-types-added-for-missing-names-depends-on-the-hash-seed) | The order of the types added for missing names depends on the hash seed |
| [inno_I-3](bugs/inno_I.md#3-a-function-whose-body-is-empty-makes-the-disassembly-fail-with-keyerror-0) | A function whose body is empty makes the disassembly fail with `KeyError: 0` |
| [inno_I-4](bugs/inno_I.md#4-negative-and-decorated-indices-in-the-declaration-of-an-exported-function) | Negative and decorated indices in the declaration of an exported function |
| [inno_I-5](bugs/inno_I.md#5-functionget_basic_blocks-reports-an-error-only-once) | `Function.get_basic_blocks` reports an error only once |

## installers

16 defects, details in [`bugs/installers.md`](bugs/installers.md).

| Id | Summary |
|----|---------|
| [installers-1](bugs/installers.md#1-xtpyi-the-python-version-of-the-cookie-is-parsed-wrongly-for-python-310-and-later) | xtpyi: the Python version of the cookie is parsed wrongly for Python 3.10 and later |
| [installers-2](bugs/installers.md#2-xtpyi-decompilation-depends-on-the-iteration-order-of-a-set-of-bytes) | xtpyi: decompilation depends on the iteration order of a set of bytes |
| [installers-3](bugs/installers.md#3-fallback-marshal-reader-type_long-digits-in-the-wrong-order-size-unsigned-complex-parts-swapped) | Fallback marshal reader: `TYPE_LONG` digits in the wrong order, size unsigned, complex parts swapped |
| [installers-4](bugs/installers.md#4-xtpyi--u-does-not-imply--c-as-its-help-says) | xtpyi: `-u` does not imply `-c` as its help says |
| [installers-5](bugs/installers.md#5-xtnuitka-one-resource-that-starts-with-ka-but-is-not-an-archive-breaks-the-unit) | xtnuitka: one resource that starts with `KA` but is not an archive breaks the unit |
| [installers-1](bugs/installers.md#1-xtsf-the-fallback-to-the-version-resource-of-setup-factory-9-is-dead-code) | xtsf: the fallback to the version resource of Setup Factory 9 is dead code |
| [installers-2](bugs/installers.md#2-xtnode-escaped-quotes-in-the-entry-point-string-of-a-pkg-prelude-end-the-string) | xtnode: escaped quotes in the entry point string of a pkg prelude end the string |
| [installers-3](bugs/installers.md#3-xtnode-a-nexe-resource-table-with-a-single-entry-and-no-wrapper-object-fails) | xtnode: a nexe resource table with a single entry and no wrapper object fails |
| [installers-4](bugs/installers.md#4-xtmacho-architectures-without-a-name-are-extracted-as-none) | xtmacho: architectures without a name are extracted as `None` |
| [installers-1](bugs/installers.md#1-xtnsis-opcodes-from-sectionset-on-are-decompiled-as-the-wrong-commands) | xtnsis: opcodes from SectionSet on are decompiled as the wrong commands |
| [installers-2](bugs/installers.md#2-xtnsis-setcompressordictsize-shows-a-value-read-from-the-wrong-offset) | xtnsis: `SetCompressorDictSize` shows a value read from the wrong offset |
| [installers-3](bugs/installers.md#3-xtnsis-the-registers-0-9-are-written-as-v0-v9) | xtnsis: the registers `$0`-`$9` are written as `$V0`-`$V9` |
| [installers-4](bugs/installers.md#4-xtnsis-unicode-installers-with-characters-outside-the-bmp-cannot-be-extracted-at-all) | xtnsis: Unicode installers with characters outside the BMP cannot be extracted at all |
| [installers-5](bugs/installers.md#5-xtnsis-lzma-archives-with-a-dictionary-size-that-is-not-2n-or-32n-1-fail) | xtnsis: LZMA archives with a dictionary size that is not 2^n or 3*2^(n-1) fail |
| [installers-6](bugs/installers.md#6-xtnsis-non-solid-lzma-archives-with-the-bcj-filter-flag-always-fail) | xtnsis: non-solid LZMA archives with the BCJ filter flag always fail |
| [installers-7](bugs/installers.md#7-xtnsis-nested-shell-folder-strings-recurse-without-bound) | xtnsis: nested shell-folder strings recurse without bound |

## leftovers

6 defects, details in [`bugs/leftovers.md`](bugs/leftovers.md).

| Id | Summary |
|----|---------|
| [leftovers-1](bugs/leftovers.md#1-run--t-never-terminates-a-process-that-writes-nothing) | `run -t` never terminates a process that writes nothing |
| [leftovers-2](bugs/leftovers.md#2-run-with--s--m-or--t-can-lose-output-at-the-end-of-the-process) | `run` with `-s`, `-m` or `-t` can lose output at the end of the process |
| [leftovers-3](bugs/leftovers.md#3-unq-baidu-decoder-only-changes-the-first-byte-of-each-chunk) | `unq` Baidu decoder only changes the first byte of each chunk |
| [leftovers-4](bugs/leftovers.md#4-unq-microsoft-defender-pc-magic-numbers-are-probably-read-in-the-wrong-byte-order) | `unq` Microsoft Defender (PC) magic numbers are probably read in the wrong byte order |
| [leftovers-5](bugs/leftovers.md#5-iffx-with-a-regular-expression-that-evaluates-to-an-integer-matches-null-bytes) | `iffx` with a regular expression that evaluates to an integer matches null bytes |
| [leftovers-6](bugs/leftovers.md#6-iffid-and-autoxor-crash-on-truncated-headers) | `iffid` (and `autoxor`) crash on truncated headers |

## meow

2 defects, details in [`bugs/meow.md`](bugs/meow.md).

| Id | Summary |
|----|---------|
| [meow-1](bugs/meow.md#1-rar3-rar3-salt-and-verifier-are-read-from-the-end-of-the-file-not-the-header) | RAR3 (`$RAR3$`) salt and verifier are read from the end of the file, not the header |
| [meow-2](bugs/meow.md#2-latent-pdf-o-u-oe-ue-are-only-read-as-hexadecimal-string-literals) | (latent) PDF `/O`, `/U`, `/OE`, `/UE` are only read as hexadecimal string literals |

## misc2

11 defects, details in [`bugs/misc2.md`](bugs/misc2.md).

| Id | Summary |
|----|---------|
| [misc2-1](bugs/misc2.md#1-class-attributes-mutated-by-callbacks-leak-state-between-highlighted-texts) | Class attributes mutated by callbacks leak state between highlighted texts |
| [misc2-2](bugs/misc2.md#2-csoundorchestralexername_callback-yields-positions-relative-to-the-name) | `CsoundOrchestraLexer.name_callback` yields positions relative to the name |
| [misc2-3](bugs/misc2.md#3-the-xquery-callbacks-yield-every-group-at-the-start-of-the-match) | The XQuery callbacks yield every group at the start of the match |
| [misc2-4](bugs/misc2.md#4-dead-xquery-callbacks-that-would-raise-attributeerror) | Dead XQuery callbacks that would raise `AttributeError` |
| [misc2-5](bugs/misc2.md#5-modula2lexerdialectm2isoxds-is-ignored) | `Modula2Lexer(dialect='m2iso+xds')` is ignored |
| [misc2-6](bugs/misc2.md#6-tntlexer-depends-on-the-interpreters-recursion-limit) | `TNTLexer` depends on the interpreter's recursion limit |
| [misc2-7](bugs/misc2.md#7-perl6lexerbrackets_callback-sets-ctxpos-past-the-end-of-the-text) | `Perl6Lexer.brackets_callback` sets `ctx.pos` past the end of the text |
| [misc2-8](bugs/misc2.md#8-some-token-patterns-depend-on-the-hash-seed) | Some token patterns depend on the hash seed |
| [misc2-9](bugs/misc2.md#9-a-format-modifier-whose-handlers-return-an-iterator-writes-the-address-of-the-object) | A format modifier whose handlers return an iterator writes the address of the object |
| [misc2-10](bugs/misc2.md#10-a-unit-used-as-a-format-handler-on-an-integer-processes-that-many-zero-bytes) | A unit used as a format handler on an integer processes that many zero bytes |
| [misc2-11](bugs/misc2.md#11-xtrpa-the-names-of-archive-entries-keyed-by-sets-of-strings-depend-on-the-hash-seed) | `xtrpa`: the names of archive entries keyed by sets of strings depend on the hash seed |

## office-crypt

5 defects, details in [`bugs/office-crypt.md`](bugs/office-crypt.md).

| Id | Summary |
|----|---------|
| [office-crypt-1](bugs/office-crypt.md#1-ecma-376-standard-an-encryptedpackage-whose-length-is-not-8-plus-a-multiple-of-16-crashes) | ECMA-376 Standard: an EncryptedPackage whose length is not 8 plus a multiple of 16 crashes |
| [office-crypt-2](bugs/office-crypt.md#2-xor-obfuscation-excel-a-password-of-16-or-more-characters-crashes-after-it-verified) | XOR obfuscation (Excel): a password of 16 or more characters crashes after it verified |
| [office-crypt-3](bugs/office-crypt.md#3-agile-encryption-with-aes-192-keybits-192-can-never-be-decrypted) | Agile encryption with AES-192 (keyBits 192) can never be decrypted |
| [office-crypt-4](bugs/office-crypt.md#4-powerpoint-an-encryption-session-record-that-reaches-over-the-stream-end-crashes) | PowerPoint: an encryption session record that reaches over the stream end crashes |
| [office-crypt-5](bugs/office-crypt.md#5-powerpoint-only-the-last-edit-is-read-dead-loop) | PowerPoint: only the last edit is read (dead loop) |

## office-doc

6 defects, details in [`bugs/office-doc.md`](bugs/office-doc.md).

| Id | Summary |
|----|---------|
| [office-doc-1](bugs/office-doc.md#1-docmeta-a-property-part-of-an-ooxml-file-that-is-not-well-formed-stops-the-unit) | docmeta: a property part of an OOXML file that is not well-formed stops the unit |
| [office-doc-2](bugs/office-doc.md#2-docmeta-unexpected-structure-of-docpropscustomxml-raises-assertionerror--keyerror) | docmeta: unexpected structure of `docProps/custom.xml` raises `AssertionError` / `KeyError` |
| [office-doc-3](bugs/office-doc.md#3-docmeta--t-with-a-vt_blob-property-prints-a-memory-address-json-output-fails) | docmeta: `-t` with a `VT_BLOB` property prints a memory address; JSON output fails |
| [office-doc-4](bugs/office-doc.md#4-docmeta-digits-that-strisdigit-accepts-but-int-does-not-stop-the-unit) | docmeta: digits that `str.isdigit` accepts but `int` does not stop the unit |
| [office-doc-5](bugs/office-doc.md#5-docmeta-references-to-undeclared-xml-entities-become-random-uuids-in-the-output) | docmeta: references to undeclared XML entities become random UUIDs in the output |
| [office-doc-6](bugs/office-doc.md#6-doctxt-typo-in-the-log-message) | doctxt: typo in the log message |

## office-formula

3 defects, details in [`bugs/office-formula.md`](bugs/office-formula.md).

| Id | Summary |
|----|---------|
| [office-formula-1](bugs/office-formula.md#1-column_letters-loops-forever-on-a-negative-column-and-so-does-the-synthesizer) | `column_letters` loops forever on a negative column, and so does the synthesizer |
| [office-formula-2](bugs/office-formula.md#2-ref2rc-accepts-a-reference-followed-by-a-newline) | `ref2rc` accepts a reference followed by a newline |
| [office-formula-3](bugs/office-formula.md#3-parse_formula-loops-forever-and-eats-memory-with-an-empty-list-separator) | `parse_formula` loops forever (and eats memory) with an empty list separator |

## office-mail

3 defects, details in [`bugs/office-mail.md`](bugs/office-mail.md).

| Id | Summary |
|----|---------|
| [office-mail-1](bugs/office-mail.md#1-a-mix-of-plain-and-numbered-rfc-2231-parameters-crashes-xtmail-with-typeerror) | A mix of plain and numbered RFC 2231 parameters crashes xtmail with `TypeError` |
| [office-mail-2](bugs/office-mail.md#2-a-single-received-header-never-produces-receivedtrace) | A single `Received` header never produces `ReceivedTrace` |
| [office-mail-3](bugs/office-mail.md#3-the-manual-base64-fallback-of-_get_parts_regular-is-dead-code) | The manual base64 fallback of `_get_parts_regular` is dead code |

## office-mdb

2 defects, details in [`bugs/office-mdb.md`](bugs/office-mdb.md).

| Id | Summary |
|----|---------|
| [office-mdb-1](bugs/office-mdb.md#1-a-short-fixed-length-value-in-msysobjects-makes-the-whole-database-unreadable) | A short fixed-length value in MSysObjects makes the whole database unreadable |
| [office-mdb-2](bugs/office-mdb.md#2-_get_overflow_record-does-not-mask-the-flags-of-the-previous-offset-when-its-low-byte-is-zero) | `_get_overflow_record` does not mask the flags of the previous offset when its low byte is zero |

## office-msi

5 defects, details in [`bugs/office-msi.md`](bugs/office-msi.md).

| Id | Summary |
|----|---------|
| [office-msi-1](bugs/office-msi.md#1-a-database-with-an-empty-string-pool-fails-with-max-iterable-argument-is-empty) | A database with an empty string pool fails with `max() iterable argument is empty` |
| [office-msi-2](bugs/office-msi.md#2-a-table-without-the-expected-number-of-columns-stops-the-whole-extraction) | A table without the expected number of columns stops the whole extraction |
| [office-msi-3](bugs/office-msi.md#3-a-cell-that-is-an-integer-where-the-unit-expects-a-string-stops-the-whole-extraction) | A cell that is an integer where the unit expects a string stops the whole extraction |
| [office-msi-4](bugs/office-msi.md#4-a-string-reference-of-zero-in-_columns-or-_tables-raises-assertionerror) | A string reference of zero in `_Columns` or `_Tables` raises `AssertionError` |
| [office-msi-5](bugs/office-msi.md#5-the-warnings-about-table-names-come-in-an-order-that-depends-on-string-hashing) | The warnings about table names come in an order that depends on string hashing |

## office-olefile

8 defects, details in [`bugs/office-olefile.md`](bugs/office-olefile.md).

| Id | Summary |
|----|---------|
| [office-olefile-1](bugs/office-olefile.md#1-vt_lpwstr-strings-lose-their-last-character-when-it-is-below-u0100) | VT_LPWSTR strings lose their last character when it is below U+0100 |
| [office-olefile-2](bugs/office-olefile.md#2-a-compound-file-whose-directory-chain-is-empty-raises-indexerror) | A compound file whose directory chain is empty raises IndexError |
| [office-olefile-3](bugs/office-olefile.md#3-fatdifat-sectors-outside-of-the-file-raise-eoferror-not-olefileerror) | FAT/DIFAT sectors outside of the file raise EOFError, not OleFileError |
| [office-olefile-4](bugs/office-olefile.md#4-a-sector-shift-below-2-crashes-with-structerror) | A sector shift below 2 crashes with struct.error |
| [office-olefile-5](bugs/office-olefile.md#5-write_stream-leaves-a-half-written-file-when-a-chain-leaves-the-buffer) | write_stream leaves a half-written file when a chain leaves the buffer |
| [office-olefile-6](bugs/office-olefile.md#6-_clean_property-never-cleans-blobs) | `_clean_property` never cleans blobs |
| [office-olefile-7](bugs/office-olefile.md#7-mini-sector-size-from-a-huge-shift-chain-length-by-float-division) | Mini sector size from a huge shift: chain length by float division |
| [office-olefile-8](bugs/office-olefile.md#8-a-string-property-of-only-zero-bytes-becomes-x00-instead-of-) | A string property of only zero bytes becomes "\x00" instead of "" |

## office-one

7 defects, details in [`bugs/office-one.md`](bugs/office-one.md).

| Id | Summary |
|----|---------|
| [office-one-1](bugs/office-one.md#1-a-cycle-in-the-fragments-of-a-file-node-list-makes-xtone-hang-forever) | A cycle in the fragments of a file node list makes `xtone` hang forever |
| [office-one-2](bugs/office-one.md#2-a-file-that-is-only-declared-aborts-the-whole-extraction-with-typeerror) | A file that is only declared aborts the whole extraction with `TypeError` |
| [office-one-3](bugs/office-one.md#3-the-extension-fallback-of-xtone-is-dead-code) | The extension fallback of `xtone` is dead code |
| [office-one-4](bugs/office-one.md#4-a-missing-global-identification-entry-aborts-the-extraction-with-keyerror) | A missing global identification entry aborts the extraction with `KeyError` |
| [office-one-5](bugs/office-one.md#5-nodes-of-types-that-pyonenote-does-not-parse-are-not-skipped) | Nodes of types that pyOneNote does not parse are not skipped |
| [office-one-6](bugs/office-one.md#6-a-property-of-type-0x11-property-set-raises-typeerror) | A property of type 0x11 (property set) raises `TypeError` |
| [office-one-7](bugs/office-one.md#7-a-file-node-list-that-contains-itself-recurses-until-python-gives-up) | A file node list that contains itself recurses until Python gives up |

## office-pcode

8 defects, details in [`bugs/office-pcode.md`](bugs/office-pcode.md).

| Id | Summary |
|----|---------|
| [office-pcode-1](bugs/office-pcode.md#1-private-type--private-enum-is-rendered-as-type-dimscopekeywordsprivate) | `Private Type` / `Private Enum` is rendered as `Type DimScope(keywords=['Private'])` |
| [office-pcode-2](bugs/office-pcode.md#2-event-declarations-never-decompile) | `Event` declarations never decompile |
| [office-pcode-3](bugs/office-pcode.md#3-argsmemsetwith-uses--instead-of-) | `ArgsMemSetWith` uses `!` instead of `.` |
| [office-pcode-4](bugs/office-pcode.md#4-negative-octal-literals-print-as-oo5) | Negative octal literals print as `&Oo5&` |
| [office-pcode-5](bugs/office-pcode.md#5-an-infinite-or-nan-float-literal-fails-the-line) | An infinite or NaN float literal fails the line |
| [office-pcode-6](bugs/office-pcode.md#6-an-infinite-or-nan-singledouble-default-value-ends-the-disassembly-of-the-module) | An infinite or NaN `Single`/`Double` default value ends the disassembly of the module |
| [office-pcode-7](bugs/office-pcode.md#7-identifier-codes-just-below-the-identifier-table-pick-names-from-its-end) | Identifier codes just below the identifier table pick names from its end |
| [office-pcode-8](bugs/office-pcode.md#8-ldlhs-and-dimimplicit-report-argument-errors-instead-of-their-messages) | `LdLHS` and `DimImplicit` report argument errors instead of their messages |

## office-rtf

2 defects, details in [`bugs/office-rtf.md`](bugs/office-rtf.md).

| Id | Summary |
|----|---------|
| [office-rtf-1](bugs/office-rtf.md#1-rtfinfoparser-crashes-with-overflowerror-on-a-large-date-part) | `RtfInfoParser` crashes with `OverflowError` on a large date part |
| [office-rtf-2](bugs/office-rtf.md#2-control-word-parameters-with-more-than-4300-digits-crash-both-rtf-parsers) | Control word parameters with more than 4300 digits crash both RTF parsers |

## office-vba

7 defects, details in [`bugs/office-vba.md`](bugs/office-vba.md).

| Id | Summary |
|----|---------|
| [office-vba-1](bugs/office-vba.md#1-the-data-of-frames-and-multipage-controls-is-never-read-from-the-o-stream) | The data of frames and multipage controls is never read from the `o` stream |
| [office-vba-2](bugs/office-vba.md#2-a-tabstrip-control-with-a-large-tabdata-count-makes-the-unit-run-for-hours) | A TabStrip control with a large TabData count makes the unit run for hours |
| [office-vba-3](bugs/office-vba.md#3-tabstrip-datablock-fsize-read-as-a-4-byte-field-fitems-ignored) | TabStrip DataBlock: `fSize` read as a 4-byte field, `fItems` ignored |
| [office-vba-4](bugs/office-vba.md#4-strings-in-the-extra-data-block-of-a-site-are-not-aligned-to-four-bytes) | Strings in the extra data block of a site are not aligned to four bytes |
| [office-vba-5](bugs/office-vba.md#5-a-control-without-a-name-comes-out-under-the-folder-none) | A control without a name comes out under the folder `None` |
| [office-vba-6](bugs/office-vba.md#6-copy-tokens-that-reach-before-the-start-of-the-output-read-from-its-end) | Copy tokens that reach before the start of the output read from its end |
| [office-vba-7](bugs/office-vba.md#7-an-mhtml-header-line-without-a-colon-drops-the-whole-document) | An MHTML header line without a colon drops the whole document |

## office-xlm

7 defects, details in [`bugs/office-xlm.md`](bugs/office-xlm.md).

| Id | Summary |
|----|---------|
| [office-xlm-1](bugs/office-xlm.md#1-the-loop-detector-never-re-anchors-a-loop-whose-state-settles-is-never-detected) | The loop detector never re-anchors: a loop whose state settles is never detected |
| [office-xlm-2](bugs/office-xlm.md#2-kernel32virtualalloc-allocates-the-requested-size-for-real) | `Kernel32.VirtualAlloc` allocates the requested size for real |
| [office-xlm-3](bugs/office-xlm.md#3-hlookup-treats-the-looked-up-value-as-a-regular-expression) | `HLOOKUP` treats the looked-up value as a regular expression |
| [office-xlm-4](bugs/office-xlm.md#4-the-output-of-deep-programs-depends-on-the-python-stack-depth-of-the-caller) | The output of deep programs depends on the Python stack depth of the caller |
| [office-xlm-5](bugs/office-xlm.md#5-wrap_literal-has-an-unreachable-branch-for-integral-floats) | `wrap_literal` has an unreachable branch for integral floats |
| [office-xlm-6](bugs/office-xlm.md#6-offset-rejects-booleans-and-empty-cells-as-offsets-with-a-python-error-step) | `OFFSET` rejects booleans and empty cells as offsets with a Python error step |
| [office-xlm-7](bugs/office-xlm.md#7-unbounded-work-on-huge-ranges) | Unbounded work on huge ranges |

## office-xls

6 defects, details in [`bugs/office-xls.md`](bugs/office-xls.md).

| Id | Summary |
|----|---------|
| [office-xls-1](bugs/office-xls.md#1-xlxtr-crashes-with-indexerror-on-a-reference-with-an-empty-sheet-part) | `xlxtr` crashes with IndexError on a reference with an empty sheet part |
| [office-xls-2](bugs/office-xls.md#2-xlxtr-crashes-with-unicodeencodeerror-on-an-ooxml-string-escape-of-a-surrogate) | `xlxtr` crashes with UnicodeEncodeError on an OOXML string escape of a surrogate |
| [office-xls-3](bugs/office-xls.md#3-an-ooxml-row-number-with-more-than-4300-digits-escapes-as-valueerror) | An OOXML row number with more than 4300 digits escapes as ValueError |
| [office-xls-4](bugs/office-xls.md#4-xlxtr-documentation-without-references-the-unit-does-not-list-sheet-names) | `xlxtr` documentation: without references the unit does not list sheet names |
| [office-xls-5](bugs/office-xls.md#5-iterparse-loop-clears-elements-that-the-parser-has-already-built-further) | `iterparse` loop clears elements that the parser has already built further |
| [office-xls-6](bugs/office-xls.md#6-xlsb-a-style-part-that-fails-to-load-leaves-a-partial-table-behind) | XLSB: a style part that fails to load leaves a partial table behind |

## pattern

72 defects, details in [`bugs/pattern.md`](bugs/pattern.md).

| Id | Summary |
|----|---------|
| [pattern-1](bugs/pattern.md#1-the-format-numarray-does-not-compile-carve-num-always-fails) | The format `numarray` does not compile: `carve [num]` always fails |
| [pattern-2](bugs/pattern.md#2-num-cannot-be-used-in-any-regular-expression-argument) | `(??num)` cannot be used in any regular expression argument |
| [pattern-3](bugs/pattern.md#3-base58-and-base62-fail-everywhere-not-only-in-b58--f-and-b62--f) | `base58` and `base62` fail everywhere, not only in `b58 -F` and `b62 -F` |
| [pattern-4](bugs/pattern.md#4-a-group-that-did-not-take-part-in-a-match-is-written-as-its-own-number) | A group that did not take part in a match is written as its own number |
| [pattern-5](bugs/pattern.md#5-dnsdomain-does-not-find-names-that-contain-an-upper-case-letter) | `dnsdomain` does not find names that contain an upper case letter |
| [pattern-6](bugs/pattern.md#6-size-limits-of-carve-b64u-are-four-times-too-large) | Size limits of `carve b64u` are four times too large |
| [pattern-7](bugs/pattern.md#7-in-defanged-host-names-any-character-in-parentheses-counts-as-a-dot) | In defanged host names, any character in parentheses counts as a dot |
| [pattern-8](bugs/pattern.md#8-the-handler-pos-of-a-number-argument-takes-its-regular-expression-for-a-python-expression) | The handler `pos` of a number argument takes its regular expression for a Python expression |
| [pattern-9](bugs/pattern.md#9-a-regular-expression-argument-can-evaluate-to-an-integer-which-is-then-used-as-a-number-of-zero-bytes) | A regular expression argument can evaluate to an integer, which is then used as a number of zero bytes |
| [pattern-10](bugs/pattern.md#10-rex-fails-with-an-internal-error-for-a-group-named-like-a-derived-variable) | `rex` fails with an internal error for a group named like a derived variable |
| [pattern-11](bugs/pattern.md#11-the-format-hexdump-takes-cubic-time-on-a-long-line-of-hex-bytes) | The format `hexdump` takes cubic time on a long line of hex bytes |
| [pattern-12](bugs/pattern.md#12-the-pattern-checksjson-takes-exponential-time) | The pattern `checks.json` takes exponential time |
| [pattern-13](bugs/pattern.md#13-xtp-the-order-of-the-pattern-alternatives-is-random-so-the-same-command-gives-different-results-from-run-to-run) | xtp: the order of the pattern alternatives is random, so the same command gives different results from run to run |
| [pattern-14](bugs/pattern.md#14-xtp-xtp--and-every-other-selection-of-two-path-patterns-fails-with-a-regex-compile-error) | xtp: `xtp *` and every other selection of two path patterns fails with a regex compile error |
| [pattern-15](bugs/pattern.md#15-xtp-at-position-0-the-bracket-check-reads-the-last-byte-of-the-data-datapos---1-is-data-1) | xtp: at position 0, the bracket check reads the last byte of the data (`data[pos - 1]` is `data[-1]`) |
| [pattern-16](bugs/pattern.md#16-xtp-the-bracket-search-overwrites-pos-so-all-later-context-checks-look-at-the-wrong-place) | xtp: the bracket search overwrites `pos`, so all later context checks look at the wrong place |
| [pattern-17](bugs/pattern.md#17-xtp-the-utf-16-areas-of-the-version-check-read-the-data-at-twice-the-offset-of-the-match) | xtp: the "UTF-16" areas of the version check read the data at twice the offset of the match |
| [pattern-18](bugs/pattern.md#18-xtp-the-whitelist-check-takes-the-user-name-of-a-url-for-its-host) | xtp: the whitelist check takes the user name of a URL for its host |
| [pattern-19](bugs/pattern.md#19-xtp--f-an-unparsable-url-aborts-the-whole-chunk-with-valueerror) | xtp -f: an unparsable URL aborts the whole chunk with ValueError |
| [pattern-20](bugs/pattern.md#20-xtp--f-unc-share-roots-and-other-paths-with-at-most-one-part-are-excluded-as-date-format) | xtp -f: UNC share roots and other paths with at most one part are excluded as "date format" |
| [pattern-21](bugs/pattern.md#21-xtp--f-path-heuristics-use-pathlibpath-so-results-depend-on-the-operating-system) | xtp -f: path heuristics use `pathlib.Path`, so results depend on the operating system |
| [pattern-22](bugs/pattern.md#22-xtp-pattern-masks-are-case-insensitive-on-windows-only) | xtp: pattern masks are case-insensitive on Windows only |
| [pattern-23](bugs/pattern.md#23-xtp--f-dead-code-the-no-characteristic-parts-path-check-can-never-trigger) | xtp -f: dead code, the "no characteristic parts" path check can never trigger |
| [pattern-24](bugs/pattern.md#24-xtp--f-the-seen-before-pattern-is-built-from-the-host-name-without-escaping) | xtp -f: the "seen before" pattern is built from the host name without escaping |
| [pattern-25](bugs/pattern.md#25-xtp--f-a-host-with-a-port-is-never-checked-as-an-ipv4-address) | xtp -f: a host with a port is never checked as an IPv4 address |
| [pattern-26](bugs/pattern.md#26-xtp--f-the-email-filter-removes-leading-digits-from-the-address) | xtp -f: the email filter removes leading digits from the address |
| [pattern-27](bugs/pattern.md#27-xtp--r--f-an-indicator-that-was-excluded-once-is-excluded-at-every-later-position) | xtp -r -f: an indicator that was excluded once is excluded at every later position |
| [pattern-28](bugs/pattern.md#28-indicatorsmd5--sha1--sha256-have-no-boundaries-and-match-inside-longer-hex-strings) | indicators.md5 / sha1 / sha256 have no boundaries and match inside longer hex strings |
| [pattern-29](bugs/pattern.md#29-indicatorsipv6-matches-c-scope-operators-and-other-short-colon-strings) | indicators.ipv6 matches C++ scope operators and other short colon strings |
| [pattern-30](bugs/pattern.md#30-struct-a-field-format-that-is-the-name-of-a-python-builtin-crashes-with-an-internal-typeerror) | struct: a field format that is the name of a Python builtin crashes with an internal TypeError |
| [pattern-31](bugs/pattern.md#31-struct-evaluating-an-expression-in-an-output-format-writes-all-symbols-back-into-the-chunks-variables) | struct: evaluating an expression in an output format writes all symbols back into the chunk's variables |
| [pattern-32](bugs/pattern.md#32-struct-the-leftover-chunk-of--m-carries-variables-of-records-including-those-of-the-aborted-record) | struct: the leftover chunk of -M carries variables of records, including those of the aborted record |
| [pattern-33](bugs/pattern.md#33-struct-a-field-pipeline-can-leave-a-generator-object-as-the-value-of-a-field) | struct: a field pipeline can leave a generator object as the value of a field |
| [pattern-34](bugs/pattern.md#34-struct-documentation-names-format-character-e-for-7-bit-encoded-integers-the-code-implements-k) | struct: documentation names format character E for 7-bit encoded integers, the code implements k |
| [pattern-35](bugs/pattern.md#35-struct-help-of--u--until-says-the-opposite-of-what-it-does-and-it-is-not-limited-to-multi-mode) | struct: help of -u/--until says the opposite of what it does, and it is not limited to multi mode |
| [pattern-36](bugs/pattern.md#36-struct-a-nested-format-field-with-a-colon-cannot-be-used-in-a-field-format) | struct: a nested format field with a colon cannot be used in a field format |
| [pattern-37](bugs/pattern.md#37-struct-readers-disagree-about-the-bit-buffer-after-a-bit-field) | struct: readers disagree about the bit buffer after a bit field |
| [pattern-38](bugs/pattern.md#38-struct-unreachable-check-for-the-rest-marker-and-misleading-message-for-one-character-names) | struct: unreachable check for the rest marker and misleading message for one-character names |
| [pattern-39](bugs/pattern.md#39-xtw-polkadot-addresses-of-47-characters-are-never-found) | xtw: Polkadot addresses of 47 characters are never found |
| [pattern-40](bugs/pattern.md#40-xtw-a-ton-address-that-ends-with-a-hyphen-is-not-found) | xtw: a TON address that ends with a hyphen is not found |
| [pattern-41](bugs/pattern.md#41-xtw-the-atom-pattern-admits-cosmosvaloper1-and-similar-the-validator-rejects-all-of-them) | xtw: the ATOM pattern admits `cosmosvaloper1...` and similar, the validator rejects all of them |
| [pattern-42](bugs/pattern.md#42-xtw-xrp-x-addresses-are-not-validated-at-all-any-47-characters-after-x-are-a-wallet) | xtw: XRP X-addresses are not validated at all, any 47 characters after `X` are a wallet |
| [pattern-43](bugs/pattern.md#43-xtw-bech32-addresses-in-mixed-case-pass-the-check) | xtw: Bech32 addresses in mixed case pass the check |
| [pattern-44](bugs/pattern.md#44-urlguards-run-lengths-in-proofpoint-v3-urls-are-decoded-wrongly) | urlguards: run lengths in Proofpoint v3 URLs are decoded wrongly |
| [pattern-45](bugs/pattern.md#45-urlguards-a-proofpoint-v3-url-whose-original-url-ends-with-a-replaced-character-crashes-the-unit) | urlguards: a Proofpoint v3 URL whose original URL ends with a replaced character crashes the unit |
| [pattern-46](bugs/pattern.md#46-urlguards-unescaped-dots-in-the-host-patterns-let-a-bracket-through-which-crashes-the-unit) | urlguards: unescaped dots in the host patterns let a bracket through, which crashes the unit |
| [pattern-47](bugs/pattern.md#47-mimewords-a-word-without-text-is-removed-even-if-its-charset-is-unknown) | mimewords: a word without text is removed even if its charset is unknown |
| [pattern-48](bugs/pattern.md#48-mimewords-characters-beyond-ascii-inside-a-q-encoded-word-turn-into-uxxxx-text-or-raw-bytes) | mimewords: characters beyond ASCII inside a Q-encoded word turn into `\uXXXX` text or raw bytes |
| [pattern-49](bugs/pattern.md#49-mimewords-a-word-in-the-charset-unicode-escape-with-a-surrogate-crashes-the-unit) | mimewords: a word in the charset `unicode-escape` with a surrogate crashes the unit |
| [pattern-50](bugs/pattern.md#50-carve_zip-takes-time-exponential-in-the-number-of-archives-in-the-input) | carve_zip takes time exponential in the number of archives in the input |
| [pattern-51](bugs/pattern.md#51-carve_zip-reports-every-earlier-archive-several-times-and-as-merged-blobs) | carve_zip reports every earlier archive several times, and as merged blobs |
| [pattern-52](bugs/pattern.md#52-carve_zip-finds-nothing-when-a-signature-of-an-end-record-follows-the-archive) | carve_zip finds nothing when a signature of an end record follows the archive |
| [pattern-53](bugs/pattern.md#53-an-empty-zip-archive-cannot-be-parsed) | An empty zip archive cannot be parsed |
| [pattern-54](bugs/pattern.md#54-intintervalunionaddi-shrinks-an-interval-that-swallows-a-shorter-one) | IntIntervalUnion.addi shrinks an interval that swallows a shorter one |
| [pattern-55](bugs/pattern.md#55-carve_tar-reports-archives-that-are-up-to-10240-bytes-too-long) | carve_tar reports archives that are up to 10240 bytes too long |
| [pattern-56](bugs/pattern.md#56-carve_tar-hangs-on-a-header-with-a-huge-size) | carve_tar hangs on a header with a huge size |
| [pattern-57](bugs/pattern.md#57-carve_tar-takes-quadratic-time-for-an-archive-that-is-cut-off) | carve_tar takes quadratic time for an archive that is cut off |
| [pattern-58](bugs/pattern.md#58-carve_xml-takes-quadratic-time-for-tags-that-are-not-closed) | carve_xml takes quadratic time for tags that are not closed |
| [pattern-59](bugs/pattern.md#59-carve_xml-reports-an-end-behind-the-input-for-utf-16-text) | carve_xml reports an end behind the input for UTF-16 text |
| [pattern-60](bugs/pattern.md#60-carve_pe-never-ends-for-a-file-whose-computed-size-is-zero) | carve_pe never ends for a file whose computed size is zero |
| [pattern-61](bugs/pattern.md#61-carve_pe--f-has-no-effect) | carve_pe -f has no effect |
| [pattern-62](bugs/pattern.md#62-carve_pe-fails-with-indexerror-when-the-computed-size-ends-inside-the-file-header) | carve_pe fails with IndexError when the computed size ends inside the file header |
| [pattern-63](bugs/pattern.md#63-carve_pe-reports-sizes-and-ends-far-behind-the-input) | carve_pe reports sizes and ends far behind the input |
| [pattern-64](bugs/pattern.md#64-carve_png-does-not-carve-an-image-at-offset-zero-and-stops-there) | carve_png does not carve an image at offset zero and stops there |
| [pattern-65](bugs/pattern.md#65-carve_json--a-fails-on-empty-input) | carve_json -a fails on empty input |
| [pattern-66](bugs/pattern.md#66-carve_json-fails-on-a-number-with-more-than-4300-digits) | carve_json fails on a number with more than 4300 digits |
| [pattern-67](bugs/pattern.md#67-carve_elf-ignores-a-32-bit-file-in-the-last-63-bytes-of-the-input) | carve_elf ignores a 32-bit file in the last 63 bytes of the input |
| [pattern-68](bugs/pattern.md#68-carve_lnk-accepts-a-header-that-is-cut-off-and-reports-an-end-behind-the-input) | carve_lnk accepts a header that is cut off and reports an end behind the input |
| [pattern-69](bugs/pattern.md#69-carve_lnk-takes-the-data-behind-a-shortcut-for-extra-data-blocks) | carve_lnk takes the data behind a shortcut for extra data blocks |
| [pattern-70](bugs/pattern.md#70-carve_rtf-gives-up-at-the-first-document-that-is-not-closed-and-counts-escaped-braces) | carve_rtf gives up at the first document that is not closed, and counts escaped braces |
| [pattern-71](bugs/pattern.md#71-carve_pdf-scans-the-rest-of-the-input-again-for-every-header-without-a-trailer) | carve_pdf scans the rest of the input again for every header without a trailer |
| [pattern-72](bugs/pattern.md#72-the-depth-of-nested-tar-headers-that-carve_tar-accepts-depends-on-the-call-stack) | The depth of nested tar headers that carve_tar accepts depends on the call stack |

## pdf

6 defects, details in [`bugs/pdf.md`](bugs/pdf.md).

| Id | Summary |
|----|---------|
| [pdf-1](bugs/pdf.md#1-pdfcrypt--r--u-sets-the-owner-password-anyway) | `pdfcrypt -R -u` sets the owner password anyway |
| [pdf-2](bugs/pdf.md#2-a-real-number-that-is-not-valid-json-makes-xtpdf-fail) | A real number that is not valid JSON makes xtpdf fail |
| [pdf-3](bugs/pdf.md#3-a-name-that-is-not-valid-utf-8-makes-xtpdf-fail) | A name that is not valid UTF-8 makes xtpdf fail |
| [pdf-4](bugs/pdf.md#4-pikepdf-rewrites-the-page-tree-before-the-walk-a-repeated-pages-node-makes-xtpdf-fail) | pikepdf rewrites the page tree before the walk; a repeated /Pages node makes xtpdf fail |
| [pdf-5](bugs/pdf.md#5-dead-code-after-raise-in-xtpdfunpack) | Dead code after `raise` in `xtpdf.unpack` |
| [pdf-6](bugs/pdf.md#6-pdfcrypt-decrypts-unencrypted-metadata-streams) | pdfcrypt decrypts unencrypted metadata streams |

## published

8 defects, details in [`bugs/published.md`](bugs/published.md).

| Id | Summary |
|----|---------|
| [published-1](bugs/published.md#1-load_pipeline-splits-some-quoted-command-lines-wrongly-or-crashes-on-them) | `load_pipeline` splits some quoted command lines wrongly or crashes on them |
| [published-2](bugs/published.md#2-readme-example-uses-a-removed-option-carve-pe--r) | README example uses a removed option: `carve-pe -R` |
| [published-3](bugs/published.md#3-docstring-example-emit-1234--cca-x1-x1-is-rejected) | Docstring example `emit 1234 \| cca x::1 x::1` is rejected |
| [published-4](bugs/published.md#4-tutorial-v0x07-dcrat-cell-13-cannot-succeed-for-any-input) | Tutorial v0x07 (DCRat) cell 13 cannot succeed for any input |
| [published-5](bugs/published.md#5-tutorial-v0x05-cell-87-names-its-input-with-a-mangled-umlaut) | Tutorial v0x05 cell 87 names its input with a mangled umlaut |
| [published-6](bugs/published.md#6-docstring-example-in-refinerylibmetapy-depends-on-cmd-argument-rules) | Docstring example in `refinery/lib/meta.py` depends on CMD argument rules |
| [published-7](bugs/published.md#7-base-with-a-small-alphabet-crashes-on-a-short-last-block) | `base` with a small alphabet crashes on a short last block |
| [published-8](bugs/published.md#8-decompress-prefers-a-2-byte-lzw-result-over-the-correct-raw-deflate-result) | `decompress` prefers a 2-byte LZW result over the correct raw-deflate result |

## published2

2 defects, details in [`bugs/published2.md`](bugs/published2.md).

| Id | Summary |
|----|---------|
| [published2-1](bugs/published2.md#1-the-format-modifier-varh-of-the-official-flare-on-10-tutorial-no-longer-parses) | The format modifier `{var:h!}` of the official Flare-On 10 tutorial no longer parses |
| [published2-2](bugs/published2.md#2-published-pipelines-that-use-names-a-newer-refinery-renamed-documentation-drift-not-code-defects) | Published pipelines that use names a newer refinery renamed (documentation drift, not code defects) |

## published3

4 defects, details in [`bugs/published3.md`](bugs/published3.md).

| Id | Summary |
|----|---------|
| [published3-1](bugs/published3.md#1-pestrip-and-every-unit-that-loads-a-pe-through-load_pe-fails-with-an-empty-valueerror-on-input-that-is-not-a-pe) | `pestrip` (and every unit that loads a PE through `load_pe`) fails with an empty `ValueError` on input that is not a PE |
| [published3-2](bugs/published3.md#2-xtp-with-several-patterns-depends-on-the-hash-seed-known) | `xtp` with several patterns depends on the hash seed (known) |
| [published3-3](bugs/published3.md#3-published-pipelines-that-the-current-refinery-no-longer-runs-as-written-documentation-drift) | Published pipelines that the current refinery no longer runs as written (documentation drift) |
| [published3-4](bugs/published3.md#4-the--h--help-switch-closes-the-output-stream-so-any-later-io-raises-valueerror-io-operation-on-closed-file-issue-105) | The `-h`/`--help` switch closes the output stream, so any later I/O raises `ValueError: I/O operation on closed file` (issue 105) |

## pylib

10 defects, details in [`bugs/pylib.md`](bugs/pylib.md).

| Id | Summary |
|----|---------|
| [pylib-1](bugs/pylib.md#1-marshal-swaps-the-real-and-imaginary-part-of-complex-numbers) | `Marshal` swaps the real and imaginary part of complex numbers |
| [pylib-2](bugs/pylib.md#2-marshal-decodes-long-integers-in-the-wrong-digit-order-and-ignores-the-sign) | `Marshal` decodes long integers in the wrong digit order and ignores the sign |
| [pylib-3](bugs/pylib.md#3-marshal-misclassifies-arguments-that-are-cell-variables-python-311-and-later) | `Marshal` misclassifies arguments that are cell variables (Python 3.11 and later) |
| [pylib-4](bugs/pylib.md#4-marshal-can-crash-the-interpreter) | `Marshal` can crash the interpreter |
| [pylib-5](bugs/pylib.md#5-xdis-swaps-the-marshal-type-codes-of-set-and-frozenset) | xdis swaps the marshal type codes of `set` and `frozenset` |
| [pylib-6](bugs/pylib.md#6-xdis-ends-a-dictionary-at-the-first-none-key-or-value) | xdis ends a dictionary at the first `None` key or value |
| [pylib-7](bugs/pylib.md#7-xdis-keeps-the-wrong-object-for-references-to-large-tuples-and-to-the-long-integer-0) | xdis keeps the wrong object for references to large tuples and to the long integer 0 |
| [pylib-8](bugs/pylib.md#8-xdis-misreads-the-pep-552-flags-of-pyc-files) | xdis misreads the PEP 552 flags of pyc files |
| [pylib-9](bugs/pylib.md#9-copy-and-paste-error-in-a-message-of-decompile_buffer) | Copy-and-paste error in a message of `decompile_buffer` |
| [pylib-10](bugs/pylib.md#10-disassembly-fails-for-empty-code-objects-of-python-36-to-39) | Disassembly fails for empty code objects of Python 3.6 to 3.9 |

## quant

3 defects, details in [`bugs/quant.md`](bugs/quant.md).

| Id | Summary |
|----|---------|
| [quant-1](bugs/quant.md#1-resizing-i16b-and-i16n-images-byte-swaps-the-samples) | Resizing `I;16B` and `I;16N` images byte-swaps the samples |
| [quant-2](bugs/quant.md#2-the-hash-table-of-the-quantizer-never-tests-for-primes) | The hash table of the quantizer never tests for primes |
| [quant-3](bugs/quant.md#3-k-means-refinement-sorts-its-distance-table-incorrectly) | k-means refinement sorts its distance table incorrectly |

## scripting-au3

2 defects, details in [`bugs/scripting-au3.md`](bugs/scripting-au3.md).

| Id | Summary |
|----|---------|
| [scripting-au3-1](bugs/scripting-au3.md#1-parse_payload-memoizes-every-execute-payload-for-the-life-of-the-process) | `parse_payload` memoizes every `Execute` payload for the life of the process |
| [scripting-au3-2](bugs/scripting-au3.md#2-au3scripterrors-is-not-a-child-field-contrary-to-its-annotation) | `Au3Script.errors` is not a child field, contrary to its annotation |

## scripting-bat

22 defects, details in [`bugs/scripting-bat.md`](bugs/scripting-bat.md).

| Id | Summary |
|----|---------|
| [scripting-bat-1](bugs/scripting-bat.md#1-a-script-that-does-not-end-in-a-line-break-crashes-the-lexer-with-an-indexerror) | A script that does not end in a line break crashes the lexer with an `IndexError` |
| [scripting-bat-2](bugs/scripting-bat.md#2-a-statement-that-is-cut-off-raises-stopiteration-inside-a-generator) | A statement that is cut off raises `StopIteration` inside a generator |
| [scripting-bat-3](bugs/scripting-bat.md#3-a-pipe-at-the-end-of-a-line-fails-with-valueerror-empty-command) | A pipe at the end of a line fails with `ValueError: Empty Command` |
| [scripting-bat-4](bugs/scripting-bat.md#4-an-empty-group-fails-with-an-indexerror) | An empty group fails with an `IndexError` |
| [scripting-bat-5](bugs/scripting-bat.md#5-labels-that-the-first-scan-did-not-register-crash-the-parser) | Labels that the first scan did not register crash the parser |
| [scripting-bat-6](bugs/scripting-bat.md#6-goto--fails-with-a-valueerror) | `GOTO :` fails with a `ValueError` |
| [scripting-bat-7](bugs/scripting-bat.md#7-for-l-with-more-than-three-numbers-fails-with-an-indexerror) | `FOR /L` with more than three numbers fails with an `IndexError` |
| [scripting-bat-8](bugs/scripting-bat.md#8-setexe-creating-a-file-inside-for-f-and-a-variable-named-) | `set.exe`, creating a file inside `FOR /F`, and a variable named `^` |
| [scripting-bat-9](bugs/scripting-bat.md#9-1-expands-to-nothing) | `%~1` expands to nothing |
| [scripting-bat-10](bugs/scripting-bat.md#10-the-modifiers-of-for-variables-are-parsed-and-ignored) | The modifiers of FOR variables are parsed and ignored |
| [scripting-bat-11](bugs/scripting-bat.md#11-call-label-arguments-fails-and-the-arguments-of-a-called-label-are-never-set) | `CALL :label arguments` fails, and the arguments of a called label are never set |
| [scripting-bat-12](bugs/scripting-bat.md#12-with--c-a-call-of-a-label-runs-the-whole-script-again) | With `-C`, a call of a label runs the whole script again |
| [scripting-bat-13](bugs/scripting-bat.md#13-a-script-argument-with-whitespace-becomes-several-arguments) | A script argument with whitespace becomes several arguments |
| [scripting-bat-14](bugs/scripting-bat.md#14-a-caret-escaped-parenthesis-that-stands-alone-closes-a-group) | A caret-escaped parenthesis that stands alone closes a group |
| [scripting-bat-15](bugs/scripting-bat.md#15-the-synthesized-command-repeats-the-verb-and-for-shows-token-numbers-that-are-off-by-one) | The synthesized command repeats the verb, and FOR shows token numbers that are off by one |
| [scripting-bat-16](bugs/scripting-bat.md#16-further-wrong-results-of-the-emulation) | Further wrong results of the emulation |
| [scripting-bat-17](bugs/scripting-bat.md#17-the-switches-of-bat-that-select-what-is-shown-have-no-effect) | The switches of `bat` that select what is shown have no effect |
| [scripting-bat-18](bugs/scripting-bat.md#18-batfs-emits-the-remaining-files-in-a-different-order-in-every-run) | `batfs` emits the remaining files in a different order in every run |
| [scripting-bat-19](bugs/scripting-bat.md#19-batfs-asks-the-operating-system-about-emulated-paths-and-fails-for-other-drives) | `batfs` asks the operating system about emulated paths and fails for other drives |
| [scripting-bat-20](bugs/scripting-bat.md#20-cmdarg-fails-with-a-unicodeencodeerror-for-a-command-of-cmd-that-is-not-utf-8) | `cmdarg` fails with a `UnicodeEncodeError` for a command of cmd that is not UTF-8 |
| [scripting-bat-21](bugs/scripting-bat.md#21-results-that-depend-on-the-run) | Results that depend on the run |
| [scripting-bat-22](bugs/scripting-bat.md#22-dead-code) | Dead code |

## scripting-djs

6 defects, details in [`bugs/scripting-djs.md`](bugs/scripting-djs.md).

| Id | Summary |
|----|---------|
| [scripting-djs-1](bugs/scripting-djs.md#1-a-cyclic-array-makes-the-whole-deobfuscation-give-up-w1-values) | A cyclic array makes the whole deobfuscation give up (W1-values) |
| [scripting-djs-2](bugs/scripting-djs.md#2-folding-model-reports-raises-keyerror-for-a-binding-dropped-and-made-again-w1-keys-latent) | Folding model reports raises `KeyError` for a binding dropped and made again (W1-keys, latent) |
| [scripting-djs-3](bugs/scripting-djs.md#3-code-from-a-text-that-writes-a-built-in-under-a-key-it-does-not-spell-is-taken-for-inert-w1-modelfree) | Code from a text that writes a built-in under a key it does not spell is taken for inert (W1-modelfree) |
| [scripting-djs-4](bugs/scripting-djs.md#4-what-runs_code_naming_nothing_of_the_file-notes-it-read-depends-on-set-order-w2-queries-b) | What `runs_code_naming_nothing_of_the_file` notes it read depends on set order (W2-queries-b) |
| [scripting-djs-5](bugs/scripting-djs.md#5-semanticmodelfunction_scope-raises-typeerror-for-a-node-whose-body-is-a-list-w2-queries-a) | `SemanticModel.function_scope` raises `TypeError` for a node whose `body` is a list (W2-queries-a) |
| [scripting-djs-6](bugs/scripting-djs.md#6-_scope_redeclares-never-looks-into-a-declared-function-so-reflection-inlines-a-syntaxerror-w5a) | `_scope_redeclares` never looks into a declared function, so reflection inlines a `SyntaxError` (W5a) |

## scripting-js

2 defects, details in [`bugs/scripting-js.md`](bugs/scripting-js.md).

| Id | Summary |
|----|---------|
| [scripting-js-1](bugs/scripting-js.md#1-a-clause-body-that-is-no-block-fails-at-a-third-of-the-nesting-a-block-body-handles) | A clause body that is no block fails at a third of the nesting a block body handles |
| [scripting-js-2](bugs/scripting-js.md#2-ppjscript-fails-on-long-but-ordinary-operator-chains-and-where-it-fails-depends-on-the-process) | `ppjscript` fails on long but ordinary operator chains, and where it fails depends on the process |

## scripting-php

4 defects, details in [`bugs/scripting-php.md`](bugs/scripting-php.md).

| Id | Summary |
|----|---------|
| [scripting-php-1](bugs/scripting-php.md#1-a-class-member-or-trait-adaptation-that-reads-no-token-hangs-the-parser) | A class member or trait adaptation that reads no token hangs the parser |
| [scripting-php-2](bugs/scripting-php.md#2-a-number-literal-that-int-or-float-refuses-drops-its-statement-and-garbles-the-rest) | A number literal that `int` or `float` refuses drops its statement and garbles the rest |
| [scripting-php-3](bugs/scripting-php.md#3-comments-before-a-closing-or-opening-tag-are-lost) | Comments before a closing or opening tag are lost |
| [scripting-php-4](bugs/scripting-php.md#4-dead-code) | Dead code |

## scripting-ps1

1 defects, details in [`bugs/scripting-ps1.md`](bugs/scripting-ps1.md).

| Id | Summary |
|----|---------|
| [scripting-ps1-21](bugs/scripting-ps1.md#21-is_bare_command_name-caches-a-recursionerror-as-not-bare-for-the-rest-of-the-process) | `is_bare_command_name` caches a `RecursionError` as "not bare" for the rest of the process |

## scripting-vba

12 defects, details in [`bugs/scripting-vba.md`](bugs/scripting-vba.md).

| Id | Summary |
|----|---------|
| [scripting-vba-1](bugs/scripting-vba.md#1-inlining-two-constants-of-one-const-statement-deletes-the-statement-after-it) | Inlining two constants of one `Const` statement deletes the statement after it |
| [scripting-vba-2](bugs/scripting-vba.md#2-a-function-is-removed-although-statement-calls-of-it-remain) | A function is removed although statement calls of it remain |
| [scripting-vba-3](bugs/scripting-vba.md#3-a-block-statement-in-a-single-line-if-is-printed-as-a-block-which-changes-the-program) | A block statement in a single-line `If` is printed as a block, which changes the program |
| [scripting-vba-4](bugs/scripting-vba.md#4-builtins-are-folded-with-python-semantics-where-vba-differs) | Builtins are folded with Python semantics where VBA differs |
| [scripting-vba-5](bugs/scripting-vba.md#5-an-identifier-that-is-named-like-a-key-code-constant-is-replaced-wherever-it-stands) | An identifier that is named like a key code constant is replaced wherever it stands |
| [scripting-vba-6](bugs/scripting-vba.md#6-a-power-of-a-negative-number-with-a-fractional-exponent-prints-a-python-complex-number) | A power of a negative number with a fractional exponent prints a Python complex number |
| [scripting-vba-7](bugs/scripting-vba.md#7-folding-raises-on-infinities-nan-and-long-integers) | Folding raises on infinities, NaN and long integers |
| [scripting-vba-8](bugs/scripting-vba.md#8-number-tokens-that-are-no-numbers-end-the-unit) | Number tokens that are no numbers end the unit |
| [scripting-vba-9](bugs/scripting-vba.md#9-a-long-expression-makes-the-unit-return-its-input-unchanged) | A long expression makes the unit return its input unchanged |
| [scripting-vba-10](bugs/scripting-vba.md#10-end-followed-by-an-unexpected-token-swallows-that-token) | `End` followed by an unexpected token swallows that token |
| [scripting-vba-11](bugs/scripting-vba.md#11-on-error-resume-and-unknown-exit-targets-print-nothing-or-something-else) | `On Error Resume` and unknown `Exit` targets print nothing or something else |
| [scripting-vba-12](bugs/scripting-vba.md#12-dead-code) | Dead code |

## sinks

16 defects, details in [`bugs/sinks.md`](bugs/sinks.md).

| Id | Summary |
|----|---------|
| [sinks-1](bugs/sinks.md#1-peek-the-address-column-of-a-hex-dump-counts-blocks-not-bytes-when--b-is-greater-than-1) | `peek`: the address column of a hex dump counts blocks, not bytes, when `-B` is greater than 1 |
| [sinks-2](bugs/sinks.md#2-peek-a-third--m-does-nothing) | `peek`: a third `-m` does nothing |
| [sinks-3](bugs/sinks.md#3-peek--d-tabs-are-only-expanded-in-lines-that-are-cut-off) | `peek -d`: tabs are only expanded in lines that are cut off |
| [sinks-4](bugs/sinks.md#4-peek---stdout--d-the-marker-of-a-cut-off-line-is-coloured-in-the-output-that-is-not-meant-to-be-coloured) | `peek --stdout -d`: the marker of a cut-off line is coloured in the output that is not meant to be coloured |
| [sinks-5](bugs/sinks.md#5-peek--d-line-breaks-count-as-unprintable-so-text-with-short-lines-is-shown-as-utf-16-garbage) | `peek -d`: line breaks count as unprintable, so text with short lines is shown as UTF-16 garbage |
| [sinks-6](bugs/sinks.md#6-peek-the-text-column-of-a-coloured-hex-dump-is-not-padded) | `peek`: the text column of a coloured hex dump is not padded |
| [sinks-7](bugs/sinks.md#7-dump--p-file-names-are-formatted-although-formatting-is-turned-off) | `dump -p`: file names are formatted although formatting is turned off |
| [sinks-8](bugs/sinks.md#8-dump-a-chunk-whose-file-cannot-be-opened-vanishes-even-with---tee) | `dump`: a chunk whose file cannot be opened vanishes, even with `--tee` |
| [sinks-9](bugs/sinks.md#9-dumprel-a-path-with--leaves-the-working-directory) | `dumprel`: a path with `..` leaves the working directory |
| [sinks-10](bugs/sinks.md#10-iemap-the-bar-of-the-first-chunk-bypasses-colorama) | `iemap`: the bar of the first chunk bypasses `colorama` |
| [sinks-11](bugs/sinks.md#11-jvstr-the-order-of-the-strings-changes-from-run-to-run) | `jvstr`: the order of the strings changes from run to run |
| [sinks-12](bugs/sinks.md#12-jvdasm-branch-offsets-are-read-as-unsigned-numbers) | `jvdasm`: branch offsets are read as unsigned numbers |
| [sinks-13](bugs/sinks.md#13-jvdasm-a-method-handle-constant-is-shown-as-the-address-of-a-python-object) | `jvdasm`: a method handle constant is shown as the address of a Python object |
| [sinks-14](bugs/sinks.md#14-jvdasm-a-class-without-a-package-is-shown-with-a-leading-dot) | `jvdasm`: a class without a package is shown with a leading dot |
| [sinks-15](bugs/sinks.md#15-ppjson--t-every-jsontableunit-a-document-without-values-fails-with-max-iterable-argument-is-empty) | `ppjson -t` (every `JSONTableUnit`): a document without values fails with `max() iterable argument is empty` |
| [sinks-16](bugs/sinks.md#16-httprequest-the-query-of-a-get-request-is-replaced-by-a-question-mark) | `httprequest`: the query of a GET request is replaced by a question mark |

## smda

17 defects, details in [`bugs/smda.md`](bugs/smda.md).

| Id | Summary |
|----|---------|
| [smda-1](bugs/smda.md#1-vmemref-fails-with-an-attributeerror-whenever-smdas-analysis-fails) | `vmemref` fails with an `AttributeError` whenever smda's analysis fails |
| [smda-2](bugs/smda.md#2-smda-aborts-on-ff-25--ff-15-in-the-last-five-bytes-of-a-32-bit-image) | smda aborts on `FF 25` / `FF 15` in the last five bytes of a 32-bit image |
| [smda-3](bugs/smda.md#3-smda-aborts-on-a-jump-table-that-is-valid-up-to-the-end-of-the-image) | smda aborts on a jump table that is valid up to the end of the image |
| [smda-4](bugs/smda.md#4-smda-aborts-on-a-register-call-whose-value-is-read-from-the-last-bytes-of-the-image) | smda aborts on a register call whose value is read from the last bytes of the image |
| [smda-5](bugs/smda.md#5-elf-files-with-a-zero-alignment-crash-the-loader) | ELF files with a zero alignment crash the loader |
| [smda-6](bugs/smda.md#6-elf-segments-are-tested-for-the-section-flag-shf_execinstr) | ELF segments are tested for the section flag `SHF_EXECINSTR` |
| [smda-7](bugs/smda.md#7-the-elf-entry-point-is-added-to-the-image-base) | The ELF entry point is added to the image base |
| [smda-8](bugs/smda.md#8-mach-o-files-other-than-x86-64-crash-the-loader) | Mach-O files other than x86-64 crash the loader |
| [smda-9](bugs/smda.md#9-the-lief-lookup-of-the-go-label-provider-can-never-succeed) | The LIEF lookup of the Go label provider can never succeed |
| [smda-10](bugs/smda.md#10-dead-comparisons-in-the-language-heuristics) | Dead comparisons in the language heuristics |
| [smda-11](bugs/smda.md#11-a-16-byte-alignment-can-never-be-detected) | A 16-byte alignment can never be detected |
| [smda-12](bugs/smda.md#12-negative-rip-relative-displacements-of-calls-and-jumps-are-read-as-positive) | Negative RIP-relative displacements of calls and jumps are read as positive |
| [smda-13](bugs/smda.md#13-lea-reg-addr-is-treated-as-a-memory-load-when-resolving-register-calls) | `lea reg, [addr]` is treated as a memory load when resolving register calls |
| [smda-14](bugs/smda.md#14-register-call-resolution-depends-on-the-iteration-order-of-a-set) | Register call resolution depends on the iteration order of a set |
| [smda-15](bugs/smda.md#15-vmemref--b-mixes-two-address-spaces) | `vmemref -b` mixes two address spaces |
| [smda-16](bugs/smda.md#16-vmemref-addr-on-an-executable-without-functions) | `vmemref ADDR` on an executable without functions |
| [smda-17](bugs/smda.md#17-cross-run-state-in-mnemonictfidf) | Cross-run state in `MnemonicTfIdf` |

## sqlite

6 defects, details in [`bugs/sqlite.md`](bugs/sqlite.md).

| Id | Summary |
|----|---------|
| [sqlite-1](bugs/sqlite.md#1-empty-input-crashes-with-memoryerror) | Empty input crashes with MemoryError |
| [sqlite-2](bugs/sqlite.md#2-blob-columns-are-keyed-by-their-index-instead-of-their-name) | Blob columns are keyed by their index instead of their name |
| [sqlite-3](bugs/sqlite.md#3-any-blob-that-is-not-valid-text-aborts-the-unit) | Any blob that is not valid text aborts the unit |
| [sqlite-4](bugs/sqlite.md#4-result-columns-with-the-same-name-overwrite-each-other) | Result columns with the same name overwrite each other |
| [sqlite-5](bugs/sqlite.md#5-pragma-page_size-always-reports-4096) | `PRAGMA page_size` always reports 4096 |
| [sqlite-6](bugs/sqlite.md#6-the-query-can-write-files-anywhere-vacuum-into-attach) | The query can write files anywhere (VACUUM INTO, ATTACH) |

## tiff

3 defects, details in [`bugs/tiff.md`](bugs/tiff.md).

| Id | Summary |
|----|---------|
| [tiff-1](bugs/tiff.md#1-pillows-libtiff-encoder-writes-garbage-for-tuple-values-of-core-tags-pagenumber) | Pillow's libtiff encoder writes garbage for tuple values of core tags (PageNumber) |
| [tiff-2](bugs/tiff.md#2-a-frame-whose-directory-libtiff-cannot-read-shows-the-pixels-of-the-previous-frame) | A frame whose directory libtiff cannot read shows the pixels of the previous frame |
| [tiff-3](bugs/tiff.md#3-libtiff-cannot-read-its-own-ccittrlew-compression-32771-strips) | libtiff cannot read its own CCITTRLEW (compression 32771) strips |

## uncompyle6_semantics

12 defects, details in [`bugs/uncompyle6_semantics.md`](bugs/uncompyle6_semantics.md).

| Id | Summary |
|----|---------|
| [uncompyle6_semantics-1](bugs/uncompyle6_semantics.md#1-customize3py-compares-the-version-tuple-with-floats) | `customize3.py` compares the version tuple with floats |
| [uncompyle6_semantics-2](bugs/uncompyle6_semantics.md#2-customizepy297-installs-n_exec_smt-instead-of-n_exec_stmt) | `customize.py:297` installs `n_exec_smt` instead of `n_exec_stmt` |
| [uncompyle6_semantics-3](bugs/uncompyle6_semantics.md#3-customize35py7075-nodekind--call-is-a-comparison-not-an-assignment) | `customize35.py:70,75` `node.kind == "call"` is a comparison, not an assignment |
| [uncompyle6_semantics-4](bugs/uncompyle6_semantics.md#4-customize36py684-unicode-is-not-defined) | `customize36.py:684` `unicode` is not defined |
| [uncompyle6_semantics-5](bugs/uncompyle6_semantics.md#5-utilpy54-better_repri-without-version) | `util.py:54` `better_repr(i)` without `version` |
| [uncompyle6_semantics-6](bugs/uncompyle6_semantics.md#6-transformpy132-the-assertion-on-a-make_function-pattr-can-never-hold) | `transform.py:132` the assertion on a `MAKE_FUNCTION` pattr can never hold |
| [uncompyle6_semantics-7](bugs/uncompyle6_semantics.md#7-make_function3py259-no_paramnames-is-not-defined) | `make_function3.py:259` `no_paramnames` is not defined |
| [uncompyle6_semantics-8](bugs/uncompyle6_semantics.md#8-pysourcepy1049-build_class-mutates-the-shared-constant-pass) | `pysource.py:1049` `build_class` mutates the shared constant `PASS` |
| [uncompyle6_semantics-9](bugs/uncompyle6_semantics.md#9-customize36py--customize37py-update-the-module-global-precedence) | `customize36.py` / `customize37.py` update the module global `PRECEDENCE` |
| [uncompyle6_semantics-10](bugs/uncompyle6_semantics.md#10-gencomppy518-falls-into-a-debugger-on-a-bad-index) | `gencomp.py:518` falls into a debugger on a bad index |
| [uncompyle6_semantics-11](bugs/uncompyle6_semantics.md#11-gencomppy653696-list_ifsappend1) | `gencomp.py:653,696` `list_ifs.append([1])` |
| [uncompyle6_semantics-12](bugs/uncompyle6_semantics.md#12-customize38py293-n_set_afor-calls-template_engine-with-the-template-unpacked) | `customize38.py:293` `n_set_afor` calls `template_engine` with the template unpacked |

## webp

6 defects, details in [`bugs/webp.md`](bugs/webp.md).

| Id | Summary |
|----|---------|
| [webp-1](bugs/webp.md#1-vp8x-without-the-alpha-flag-but-with-an-alph-chunk-mode-rgba-alpha-ignored-libwebp) | VP8X without the alpha flag but with an ALPH chunk: mode RGBA, alpha ignored (libwebp) |
| [webp-2](bugs/webp.md#2-anmf-frame-size-is-not-checked-against-the-bitstream-size-libwebp) | ANMF frame size is not checked against the bitstream size (libwebp) |
| [webp-3](bugs/webp.md#3-message-of-unidentifiedimageerror-contains-an-object-address-pillow) | Message of UnidentifiedImageError contains an object address (Pillow) |
| [webp-1](bugs/webp.md#1-methods-0-2-statloop-treats-a-zero-header-size-as-an-error-and-skips-the-probability-update-libwebp) | Methods 0-2: `StatLoop` treats a zero header size as an error and skips the probability update (libwebp) |
| [webp-1](bugs/webp.md#1-histogramcombinestochastic-re-evaluates-pairs-through-a-stale-array-slot-libwebp-benign) | HistogramCombineStochastic re-evaluates pairs through a stale array slot (libwebp, benign) |
| [webp-2](bugs/webp.md#2-palettesortkmodifiedzeng-with-one-color-leaves-the-output-palette-unwritten-libwebp-unreachable) | PaletteSort(kModifiedZeng) with one color leaves the output palette unwritten (libwebp, unreachable) |
