//! Classical ciphers: `rot`, `vigenere` and `codebook`.

use std::collections::HashMap;
use std::collections::HashSet;

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// Rotates the characters of the alphabet by the given amount.
#[derive(Default)]
pub struct Rot;

impl Unit for Rot {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let amount = args.opt_int("amount")?.unwrap_or_else(|| BigInt::from(13));
        let rot = amount.mod_floor(&BigInt::from(26)).to_u8().unwrap_or(0);
        for byte in data.data.iter_mut() {
            for zero in [b'a', b'A'] {
                if (zero..zero + 26).contains(byte) {
                    *byte = zero + (*byte - zero + rot) % 26;
                    break;
                }
            }
        }
        out.pass(data);
        Ok(())
    }
}

/// What the decorator `unicoded` does: the text between bytes that cannot be decoded is handed
/// to the given function piece by piece, and those bytes are kept as they are.
fn unicoded(data: &[u8], method: &mut dyn FnMut(&str) -> Result<String>) -> Result<Vec<u8>> {
    if !data.iter().step_by(2).any(|b| *b != 0) {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        if data.len() % 2 != 0 {
            return Err(Error::Value("'utf-16-le' codec can't decode byte 0x00: truncated data".into()));
        }
        let units: Vec<u16> = data.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text: String = char::decode_utf16(units)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| Error::Value("'utf-16-le' codec can't decode bytes: illegal encoding".into()))?;
        return Ok(method(&text)?.into_bytes());
    }
    let mut out = Vec::with_capacity(data.len());
    let mut rest = data;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.extend_from_slice(method(text)?.as_bytes());
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    let text = std::str::from_utf8(&rest[..valid]).unwrap_or("");
                    out.extend_from_slice(method(text)?.as_bytes());
                }
                // Each byte of an invalid sequence that is no ASCII byte is kept as it is.
                let mut end = valid + error.error_len().unwrap_or(rest.len() - valid);
                while end < rest.len() && (0x80..0xC0).contains(&rest[end]) {
                    end += 1;
                }
                out.extend_from_slice(&rest[valid..end]);
                rest = &rest[end..];
            }
        }
    }
    Ok(out)
}

/// Encryption and decryption using the Vigenère-Bellaso polyalphabetic cipher.
#[derive(Default)]
pub struct Vigenere;

impl Vigenere {
    fn tabula_recta(&self, args: &Args, text: &str, inverse: bool) -> Result<String> {
        let decode = |name: &str| -> Result<String> {
            String::from_utf8(args.bytes(name)?.to_vec())
                .map_err(|_| Error::Value("'utf-8' codec can't decode the argument".into()))
        };
        let mut key = decode("key")?;
        let mut alphabet = decode("alphabet")?;
        let operator = args.opt_str("operator")?.unwrap_or("add").to_lowercase();
        let case_sensitive = args.flag("case_sensitive");
        let ignore_unknown = args.flag("ignore_unknown");
        if !case_sensitive {
            key = key.to_lowercase();
            alphabet = alphabet.to_lowercase();
            let unique: HashSet<char> = alphabet.chars().collect();
            if unique.len() != alphabet.chars().count() {
                return Err(Error::Value("Duplicate entries detected in alphabet.".into()));
            }
        }
        let alphabet: Vec<char> = alphabet.chars().collect();
        let key: Vec<char> = key.chars().collect();
        let missing: Vec<String> = key.iter().filter(|c| !alphabet.contains(c)).map(|c| c.to_string()).collect();
        if !missing.is_empty() {
            return Err(Error::Value(format!(
                "key contains letters which are not from the given alphabet: {}",
                missing.join(", ")
            )));
        }
        let operator = match (operator.as_str(), inverse) {
            ("add", false) | ("sub", true) => '+',
            ("sub", false) | ("add", true) => '-',
            ("xor", _) => '^',
            (other, _) => return Err(Error::Value(format!("The value {:?} is not valid as an operator.", other))),
        };
        let size = alphabet.len() as i64;
        let mut cursor = 0usize;
        let next_key = |cursor: &mut usize| -> Result<char> {
            if key.is_empty() {
                return Err(Error::Value("generator raised StopIteration".into()));
            }
            let c = key[*cursor % key.len()];
            *cursor += 1;
            Ok(c)
        };
        let mut result = String::with_capacity(text.len());
        for letter in text.chars() {
            let uppercase = !case_sensitive && letter.is_uppercase();
            let lowered: Vec<char> = if uppercase { letter.to_lowercase().collect() } else { vec![letter] };
            let position = if lowered.len() <= alphabet.len() {
                alphabet.windows(lowered.len()).position(|w| w == lowered.as_slice())
            } else {
                None
            };
            let Some(position) = position else {
                result.extend(lowered.iter());
                if !ignore_unknown {
                    next_key(&mut cursor)?;
                }
                continue;
            };
            let k = next_key(&mut cursor)?;
            let shift = alphabet.iter().position(|c| *c == k).unwrap_or(0) as i64;
            let position = position as i64;
            let index = match operator {
                '+' => position + shift,
                '-' => position - shift,
                _ => position ^ shift,
            }
            .rem_euclid(size);
            let c = alphabet[index as usize];
            if uppercase {
                result.extend(c.to_uppercase());
            } else {
                result.push(c);
            }
        }
        Ok(result)
    }

    fn run(&self, data: &Chunk, args: &Args, out: &mut Out, inverse: bool) -> Result<()> {
        out.emit(unicoded(&data.data, &mut |text| self.tabula_recta(args, text, inverse))?);
        Ok(())
    }
}

impl Unit for Vigenere {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.run(data, args, out, true)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.run(data, args, out, false)
    }
}

/// Encodes or decodes data by replacing words from a codebook with their index bytes.
#[derive(Default)]
pub struct Codebook;

fn book(args: &Args) -> Result<Vec<Vec<u8>>> {
    let words = args.bytes("words")?;
    let mut cursor = std::io::Cursor::new(words);
    let value = rmpv::decode::read_value(&mut cursor)
        .map_err(|_| Error::Value("The given words are not a valid msgpack buffer.".into()))?;
    if (cursor.position() as usize) < words.len() {
        return Err(Error::Value("The given words are not a valid msgpack buffer.".into()));
    }
    let rmpv::Value::Array(items) = value else {
        return Err(Error::Value("The given words are not a list.".into()));
    };
    let mut book = Vec::with_capacity(items.len());
    for item in items {
        match item {
            rmpv::Value::Binary(word) => book.push(word),
            _ => return Err(Error::Value("The given words are not all byte strings.".into())),
        }
    }
    if book.len() > 256 {
        return Err(Error::Value("Only code books up to 256 entries in size are currently supported.".into()));
    }
    Ok(book)
}

impl Unit for Codebook {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let book = book(args)?;
        let mut lookup: HashMap<&[u8], u8> = HashMap::new();
        for (code, word) in book.iter().enumerate() {
            lookup.insert(word.as_slice(), code as u8);
        }
        let data = &data.data;
        let mut result = Vec::new();
        let mut position = 0usize;
        // After an empty match, the regular expression engine does not accept another empty
        // match at the same position.
        let mut must_advance = false;
        let missing = || Error::Key("b''".into());
        if book.is_empty() {
            return Err(missing());
        }
        while position <= data.len() {
            let rest = &data[position..];
            let found = book.iter().find(|word| rest.starts_with(word) && !(must_advance && word.is_empty()));
            match found {
                Some(word) => {
                    result.push(*lookup.get(word.as_slice()).ok_or_else(missing)?);
                    must_advance = word.is_empty();
                    position += word.len();
                }
                None => {
                    must_advance = false;
                    position += 1;
                }
            }
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let book = book(args)?;
        let mut result = Vec::new();
        for byte in &data.data {
            let word = book.get(*byte as usize).ok_or_else(|| Error::Index("list index out of range".into()))?;
            result.extend_from_slice(word);
        }
        out.emit(result);
        Ok(())
    }
}
