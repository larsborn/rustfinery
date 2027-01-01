# Defects in the reference found while porting the office_mail area (xtmail, lib/outlook.py)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. A mix of plain and numbered RFC 2231 parameters crashes xtmail with `TypeError`

What happens: a part with `filename*="x"; filename*0="y"` (or the same for `boundary`) makes the
whole unit fail; nothing of the message is extracted.

    $ printf 'Content-Type: multipart/mixed; boundary=B\n\n--B\nContent-Disposition: attachment; filename*="x"; filename*0="y"\n\ndata\n--B--\n' | $PY xtmail
    TypeError: '<' not supported between instances of 'int' and 'NoneType'

`email.utils.decode_params` sorts the continuations `(num, value, encoded)` where `num` is `None`
for `filename*` and an int for `filename*0`. The stdlib defect surfaces in
`refinery/units/formats/email.py:211` (`part.get_filename()`, outside the `try`) and, for a
`boundary` parameter, already inside `BytesParser.parsebytes` (`email.py:202`).

What should happen: the part is extracted under a generated name (or the name of the parameter
that can be read) and the other parts are still extracted.

Suggested fix: wrap `part.get_filename()` in `try/except TypeError` and fall back to the body
name; catch the error of `parsebytes` and fall back to treating the input as a single text part.

Rust: matches the reference (an error of type `TypeError`; `src/units/formats/office/xtmail/mime.rs`,
`decode_params`).

## 2. A single `Received` header never produces `ReceivedTrace`

What happens: `headers.json` gets a `ReceivedTrace` entry only when there are at least two
`Received` headers.

    $ printf 'Received: from a by b with c\nFrom: x@y\n\nbody\n' | $PY xtmail headers.json
    { "Received": "from a by b with c", "From": "x@y" }

Where: `refinery/units/formats/email.py:71-83`. `headers` maps a key with one value to the string
itself, so `for recv in headers.get('Received', [])` iterates the characters of the string; the
first character never starts with `'from '` and the trace is dropped.

Suggested fix: iterate `_headers.get('Received', [])` (the lists) instead of `headers`.

Rust: matches the reference (`src/units/formats/office/xtmail/mod.rs`, `headparts`).

## 3. The manual base64 fallback of `_get_parts_regular` is dead code

What happens: `part.get_payload(decode=True)` of the compat32 `Message` never raises for a message
that was parsed from bytes (bad base64 is returned as is, bad uuencode as the raw payload, and
`quopri` accepts anything), and its result is always `bytes` or `None`. The `except` branch at
`refinery/units/formats/email.py:224-242` (including the `carve('b64', ...)` call and the
warning "manually decoding part") can therefore not be reached.

Suggested fix: remove the branch, or keep it for message objects that do not come from the parser
and add a test that reaches it.

Rust: the branch is not ported (comment in `parts_regular`).
