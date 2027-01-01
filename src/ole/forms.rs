//! Port of `refinery.lib.ole.forms`: VBA user forms.
#![cfg(any(not(office_only), office_vba))]
//!
//! The parts of [MS-OFORMS] that give the names, values, captions and control tip texts of the
//! controls of a form: the site list of the `f` stream and the control data in the `o` stream.
//!
//! `ExtendedStream` counts the bytes that were requested, not the bytes that were read: reading
//! past the end of a stream gives nothing and no error, only `unpack` checks the size. This
//! port does the same with a position that can lie beyond the end of the data.

use crate::error::Error;
use crate::ole::file::OleFileLike;

/// `OleFormParsingError`, or another error of reading the streams.
#[derive(Debug)]
pub enum FormError {
    /// `OleFormParsingError`
    Parsing(String),
    /// Any other error, such as a stream that cannot be read.
    Other(Error),
}

impl std::fmt::Display for FormError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormError::Parsing(m) => f.write_str(m),
            FormError::Other(e) => write!(f, "{}", e),
        }
    }
}

type FResult<T> = std::result::Result<T, FormError>;

/// A value of a variable: `None`, a `str` or a byte string as the reference stores it.
#[derive(Clone, Debug, PartialEq)]
pub enum FormValue {
    None,
    Str(String),
    Bytes(Vec<u8>),
}

impl FormValue {
    fn bytes_or_none(data: Vec<u8>) -> FormValue {
        FormValue::Bytes(data)
    }
}

/// One variable of a form: the dict that `extract_OleFormVariables` returns.
#[derive(Clone, Debug)]
pub struct FormVariable {
    pub name: Option<String>,
    pub tag: Option<Vec<u8>>,
    pub id: u32,
    pub tabindex: u16,
    pub clsid_cache_index: u16,
    pub value: FormValue,
    pub caption: FormValue,
    pub control_tip_text: Option<Vec<u8>>,
    /// The key `group_name` exists only for MorphData controls.
    pub group_name: Option<FormValue>,
}

/// `ExtendedStream`
pub struct ExtendedStream<'a> {
    data: &'a [u8],
    pos: i128,
    path: String,
    padding: bool,
    pad_start: i128,
}

impl<'a> ExtendedStream<'a> {
    pub fn new(data: &'a [u8], path: &str) -> ExtendedStream<'a> {
        ExtendedStream { data, pos: 0, path: path.to_string(), padding: false, pad_start: 0 }
    }

    fn raw_read(&mut self, size: i128) -> &'a [u8] {
        let len = self.data.len() as i128;
        let start = self.pos.clamp(0, len) as usize;
        let end = (self.pos + size).clamp(0, len) as usize;
        self.pos += size;
        &self.data[start..end.max(start)]
    }

    fn pad(&mut self, start: i128, size: i128) {
        let offset = (self.pos - start).rem_euclid(size);
        if offset != 0 {
            self.raw_read(size - offset);
        }
    }

    pub fn read(&mut self, size: i128) -> &'a [u8] {
        if self.padding {
            self.pad(self.pad_start, size);
        }
        self.raw_read(size)
    }

    fn error(&self, reason: &str, back: i128) -> FormError {
        FormError::Parsing(format!("{}:{}: {}", self.path, self.pos - back, reason))
    }

    fn unpacks(&mut self, size: i128) -> FResult<&'a [u8]> {
        let data = self.read(size);
        if (data.len() as i128) < size {
            return Err(self.error(&format!("stream ends after {} of {} bytes", data.len(), size), size));
        }
        Ok(data)
    }

    fn u8(&mut self) -> FResult<u8> {
        Ok(self.unpacks(1)?[0])
    }

    fn u16(&mut self) -> FResult<u16> {
        let b = self.unpacks(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> FResult<u32> {
        let b = self.unpacks(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> FResult<u64> {
        let b = self.unpacks(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn check_bb(&mut self, name: &str, expected: (u8, u8)) -> FResult<()> {
        let b = self.unpacks(2)?;
        let value = (b[0], b[1]);
        if value != expected {
            return Err(self.error(&format!("Invalid {}: expected {:?} got {:?}", name, expected, value), 0));
        }
        Ok(())
    }

    fn check_u8(&mut self, name: &str, expected: u8) -> FResult<()> {
        let value = self.u8()?;
        if value != expected {
            return Err(self.error(&format!("Invalid {}: expected ({},) got ({},)", name, expected, value), 0));
        }
        Ok(())
    }

    fn check_u16(&mut self, name: &str, expected: u16) -> FResult<()> {
        let value = self.u16()?;
        if value != expected {
            return Err(self.error(&format!("Invalid {}: expected ({},) got ({},)", name, expected, value), 0));
        }
        Ok(())
    }

    fn check_u32(&mut self, name: &str, expected: u32) -> FResult<()> {
        let value = self.u32()?;
        if value != expected {
            return Err(self.error(&format!("Invalid {}: expected ({},) got ({},)", name, expected, value), 0));
        }
        Ok(())
    }

    /// `will_jump_to`: runs the body, then advances to `start + size`. Too much read is an error
    /// that replaces an error of the body, as the `finally` clause of Python does.
    fn will_jump_to<T>(&mut self, size: i128, body: impl FnOnce(&mut Self) -> FResult<T>) -> FResult<T> {
        let start = self.pos;
        let result = body(self);
        let consumed = self.pos - start;
        if consumed > size {
            return Err(self.error(&format!("Bad jump: too much read ({} > {})", consumed, size), 0));
        }
        let remaining = size - consumed;
        if remaining > 0 {
            self.raw_read(remaining);
        }
        result
    }

    /// `will_pad`: pads to four bytes after the body.
    fn will_pad<T>(&mut self, body: impl FnOnce(&mut Self) -> FResult<T>) -> FResult<T> {
        let start = self.pos;
        let result = body(self);
        self.pad(start, 4);
        result
    }

    /// `padded_struct`: every read of the body is aligned to its size.
    fn padded_struct<T>(&mut self, body: impl FnOnce(&mut Self) -> FResult<T>) -> FResult<T> {
        let previous = (self.padding, self.pad_start);
        self.padding = true;
        self.pad_start = self.pos;
        let result = body(self);
        self.pad(self.pad_start, 4);
        self.padding = previous.0;
        self.pad_start = previous.1;
        result
    }

    /// `consume`: for every flag of the mask in the list, skips the given number of bytes.
    fn consume(&mut self, mask: u64, props: &[(u32, i128)]) {
        for &(bit, size) in props {
            if mask & (1u64 << bit) != 0 {
                self.read(size);
            }
        }
    }
}

/// `StringSize`: the size of a string and whether it is compressed (Latin-1).
#[derive(Clone, Copy)]
struct StringSize {
    size: u32,
    compressed: bool,
}

impl StringSize {
    fn decode(&self, data: &[u8]) -> String {
        if self.compressed {
            crate::ole::text::latin1(data)
        } else {
            crate::ole::text::utf16le(data)
        }
    }
}

fn count_of_bytes_with_compression_flag(stream: &mut ExtendedStream) -> FResult<StringSize> {
    let count = stream.u32()?;
    Ok(StringSize { size: count & 0x7FFF_FFFF, compressed: count & 0x8000_0000 != 0 })
}

fn consume_text_props(stream: &mut ExtendedStream) -> FResult<()> {
    stream.check_bb("TextProps (versions)", (0, 2))?;
    let cb = stream.u16()?;
    stream.read(cb as i128);
    Ok(())
}

fn consume_guid_and_font(stream: &mut ExtendedStream) -> FResult<()> {
    let guid = stream.unpacks(8)?.to_vec();
    let rest = stream.unpacks(8)?.to_vec();
    let mut uuid = guid;
    uuid.extend(rest);
    // {0BE35203-8F91-11CE-9DE3-00AA004BB851}
    const STDFONT: [u8; 16] = [0x03, 0x52, 0xE3, 0x0B, 0x91, 0x8F, 0xCE, 0x11, 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51];
    // {AFC20920-DA4E-11CE-B943-00AA006887B4}
    const TEXTPROPS: [u8; 16] = [0x20, 0x09, 0xC2, 0xAF, 0x4E, 0xDA, 0xCE, 0x11, 0xB9, 0x43, 0x00, 0xAA, 0x00, 0x68, 0x87, 0xB4];
    if uuid == STDFONT {
        stream.check_u8("StdFont (version)", 1)?;
        stream.read(9);
        let face_len = stream.u8()?;
        stream.read(face_len as i128);
    } else if uuid == TEXTPROPS {
        consume_text_props(stream)?;
    } else {
        return Err(stream.error("Invalid GuidAndFont (UUID)", 16));
    }
    Ok(())
}

fn consume_guid_and_picture(stream: &mut ExtendedStream) -> FResult<()> {
    // {0BE35204-8F91-11CE-9DE3-00AA004BB851}
    let part1 = stream.unpacks(8)?;
    if part1 != [0x04, 0x52, 0xE3, 0x0B, 0x91, 0x8F, 0xCE, 0x11] {
        return Err(stream.error("Invalid GuidAndPicture (UUID part 1)", 0));
    }
    let part2 = stream.unpacks(8)?;
    if part2 != [0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51] {
        return Err(stream.error("Invalid GuidAndPicture (UUID part 1)", 0));
    }
    stream.check_u32("StdPicture (Preamble)", 0x0000_746C)?;
    let size = stream.u32()?;
    stream.read(size as i128);
    Ok(())
}

fn consume_site_class_info(stream: &mut ExtendedStream) -> FResult<()> {
    stream.check_u16("SiteClassInfo (version)", 0)?;
    let cb = stream.u16()?;
    stream.read(cb as i128);
    Ok(())
}

fn consume_form_object_depth_type_count(stream: &mut ExtendedStream) -> FResult<i64> {
    let b = stream.unpacks(2)?;
    let mixed = b[1];
    if mixed & 0x80 != 0 {
        stream.check_u8("FormObjectDepthTypeCount (SITE_TYPE)", 1)?;
        return Ok((mixed ^ 0x80) as i64);
    }
    if mixed != 1 {
        return Err(stream.error(&format!("Invalid FormObjectDepthTypeCount (SITE_TYPE): expected 1 got {}", mixed), 0));
    }
    Ok(1)
}

fn consume_ole_site_concrete_control(stream: &mut ExtendedStream) -> FResult<FormVariable> {
    stream.check_u16("OleSiteConcreteControl (version)", 0)?;
    let cb_site = stream.u16()?;
    stream.will_jump_to(cb_site as i128, |stream| {
        let propmask = stream.u32()? as u64;
        let bit = |k: u32| propmask & (1 << k) != 0;
        let (name_size, tag_len, id_val, tabindex, clsid_cache_index, tip_len) = stream.padded_struct(|stream| {
            let mut name_size = None;
            let mut tag_len = 0u32;
            let mut id_val = 0u32;
            if bit(0) {
                name_size = Some(count_of_bytes_with_compression_flag(stream)?);
            }
            if bit(1) {
                tag_len = count_of_bytes_with_compression_flag(stream)?.size;
            }
            if bit(2) {
                id_val = stream.u32()?;
            }
            stream.consume(propmask, &[(3, 4), (4, 4), (5, 4)]);
            let mut tabindex = 0u16;
            let mut clsid_cache_index = 0u16;
            if bit(6) {
                tabindex = stream.u16()?;
            }
            if bit(7) {
                clsid_cache_index = stream.u16()?;
            }
            if bit(9) {
                stream.read(2);
            }
            let mut tip_len = 0u32;
            if bit(11) {
                tip_len = count_of_bytes_with_compression_flag(stream)?.size;
            }
            stream.consume(propmask, &[(12, 4), (13, 4), (14, 4)]);
            Ok((name_size, tag_len, id_val, tabindex, clsid_cache_index, tip_len))
        })?;
        let mut name = None;
        if let Some(size) = name_size {
            if size.size > 0 {
                let data = stream.read(size.size as i128);
                name = Some(size.decode(data));
            }
        }
        let tag = if tag_len > 0 { Some(stream.read(tag_len as i128).to_vec()) } else { None };
        if bit(8) {
            stream.read(8);
        }
        let tip = stream.read(tip_len as i128);
        let control_tip_text = if tip.is_empty() { None } else { Some(tip.to_vec()) };
        Ok(FormVariable {
            name,
            tag,
            id: id_val,
            tabindex,
            clsid_cache_index,
            value: FormValue::None,
            caption: FormValue::None,
            control_tip_text,
            group_name: None,
        })
    })
}

/// `consume_FormControl`: the site of every control of a form.
fn consume_form_control(stream: &mut ExtendedStream) -> FResult<Vec<FormVariable>> {
    stream.check_bb("FormControl (versions)", (0, 4))?;
    let cb_form = stream.u16()?;
    let (propmask, no_save_class_table) = stream.will_jump_to(cb_form as i128, |stream| {
        let propmask = stream.u32()? as u64;
        stream.consume(propmask, &[(1, 4), (2, 4), (3, 4)]);
        let mut no_save_class_table = false;
        if propmask & (1 << 6) != 0 {
            let boolean_properties = stream.u32()?;
            no_save_class_table = boolean_properties & (1 << 15) != 0;
        }
        Ok((propmask, no_save_class_table))
    })?;
    if propmask & (1 << 15) != 0 {
        consume_guid_and_picture(stream)?;
    }
    if propmask & (1 << 20) != 0 {
        consume_guid_and_font(stream)?;
    }
    if propmask & (1 << 21) != 0 {
        consume_guid_and_picture(stream)?;
    }
    if !no_save_class_table {
        let count = stream.u16()?;
        for _ in 0..count {
            consume_site_class_info(stream)?;
        }
    }
    let count_of_sites = stream.u32()?;
    let count_of_bytes = stream.u32()?;
    let mut remaining = count_of_sites as i64;
    stream.will_jump_to(count_of_bytes as i128, |stream| {
        stream.will_pad(|stream| {
            while remaining > 0 {
                remaining -= consume_form_object_depth_type_count(stream)?;
            }
            Ok(())
        })?;
        let mut sites = Vec::new();
        for _ in 0..count_of_sites {
            sites.push(consume_ole_site_concrete_control(stream)?);
        }
        Ok(sites)
    })
}

/// `consume_MorphDataControl`: (value, caption, group_name).
fn consume_morph_data_control(stream: &mut ExtendedStream) -> FResult<(FormValue, FormValue, FormValue)> {
    stream.check_bb("MorphDataControl (versions)", (0, 2))?;
    let cb = stream.u16()?;
    let (propmask, value, caption, group_name) = stream.will_jump_to(cb as i128, |stream| {
        let propmask = stream.u64()?;
        let bit = |k: u32| propmask & (1u64 << k) != 0;
        let (value_size, caption_size, group_name_size) = stream.padded_struct(|stream| {
            stream.consume(
                propmask,
                &[
                    (0, 4),
                    (1, 4),
                    (2, 4),
                    (3, 4),
                    (4, 1),
                    (5, 1),
                    (6, 1),
                    (7, 1),
                    (9, 2),
                    (10, 4),
                    (11, 2),
                    (12, 2),
                    (13, 2),
                    (14, 2),
                    (15, 2),
                    (16, 1),
                    (17, 1),
                    (18, 1),
                    (20, 1),
                    (21, 1),
                ],
            );
            let value_size = if bit(22) { count_of_bytes_with_compression_flag(stream)?.size } else { 0 };
            let caption_size = if bit(23) { count_of_bytes_with_compression_flag(stream)?.size } else { 0 };
            stream.consume(propmask, &[(24, 4), (25, 4), (26, 4), (27, 2), (28, 2), (29, 2)]);
            let group_name_size = if bit(32) { count_of_bytes_with_compression_flag(stream)?.size } else { 0 };
            Ok((value_size, caption_size, group_name_size))
        })?;
        stream.read(8);
        let value = FormValue::bytes_or_none(stream.read(value_size as i128).to_vec());
        let caption = if caption_size > 0 {
            FormValue::Bytes(stream.read(caption_size as i128).to_vec())
        } else {
            FormValue::Str(String::new())
        };
        let group_name = if group_name_size > 0 {
            FormValue::Bytes(stream.read(group_name_size as i128).to_vec())
        } else {
            FormValue::Str(String::new())
        };
        Ok((propmask, value, caption, group_name))
    })?;
    if propmask & (1 << 27) != 0 {
        consume_guid_and_picture(stream)?;
    }
    if propmask & (1 << 28) != 0 {
        consume_guid_and_picture(stream)?;
    }
    consume_text_props(stream)?;
    Ok((value, caption, group_name))
}

fn simple_mask(stream: &mut ExtendedStream, name: &str) -> FResult<u64> {
    stream.check_bb(name, (0, 2))?;
    let cb = stream.u16()?;
    stream.will_jump_to(cb as i128, |stream| Ok(stream.u32()? as u64))
}

fn consume_image_control(stream: &mut ExtendedStream) -> FResult<()> {
    let propmask = simple_mask(stream, "ImageControl (versions)")?;
    if propmask & (1 << 10) != 0 {
        consume_guid_and_picture(stream)?;
    }
    if propmask & (1 << 14) != 0 {
        consume_guid_and_picture(stream)?;
    }
    Ok(())
}

fn consume_command_button_control(stream: &mut ExtendedStream) -> FResult<()> {
    let propmask = simple_mask(stream, "CommandButtonControl (versions)")?;
    if propmask & (1 << 7) != 0 {
        consume_guid_and_picture(stream)?;
    }
    if propmask & (1 << 10) != 0 {
        consume_guid_and_picture(stream)?;
    }
    consume_text_props(stream)
}

fn consume_spin_button_control(stream: &mut ExtendedStream) -> FResult<()> {
    let propmask = simple_mask(stream, "SpinButtonControl (versions)")?;
    if propmask & (1 << 13) != 0 {
        consume_guid_and_picture(stream)?;
    }
    Ok(())
}

fn consume_tab_strip_control(stream: &mut ExtendedStream) -> FResult<()> {
    stream.check_bb("TabStripControl (versions)", (0, 2))?;
    let cb = stream.u16()?;
    let (propmask, tab_data) = stream.will_jump_to(cb as i128, |stream| {
        let propmask = stream.u32()? as u64;
        stream.consume(
            propmask,
            &[
                (0, 4),
                (1, 4),
                (2, 4),
                (4, 4),
                (6, 1),
                (8, 4),
                (9, 4),
                (11, 4),
                (12, 4),
                (15, 4),
                (17, 4),
                (18, 4),
                (20, 4),
                (21, 4),
            ],
        );
        let tab_data = if propmask & (1 << 22) != 0 { stream.u32()? } else { 0 };
        Ok((propmask, tab_data))
    })?;
    if propmask & (1 << 24) != 0 {
        consume_guid_and_picture(stream)?;
    }
    consume_text_props(stream)?;
    // `for _ in range(tab_data): stream.read(4)`
    stream.raw_read(4 * tab_data as i128);
    Ok(())
}

fn consume_label_control(stream: &mut ExtendedStream) -> FResult<Vec<u8>> {
    stream.check_bb("LabelControl (versions)", (0, 2))?;
    let cb = stream.u16()?;
    let (propmask, caption) = stream.will_jump_to(cb as i128, |stream| {
        let propmask = stream.u32()? as u64;
        let caption_size = stream.padded_struct(|stream| {
            stream.consume(propmask, &[(0, 4), (1, 4), (2, 4)]);
            let caption_size =
                if propmask & (1 << 3) != 0 { count_of_bytes_with_compression_flag(stream)?.size } else { 0 };
            stream.consume(propmask, &[(4, 4), (6, 1), (7, 4), (8, 2), (9, 2), (10, 2), (11, 2), (12, 2)]);
            Ok(caption_size)
        })?;
        let caption = stream.read(caption_size as i128).to_vec();
        stream.read(8);
        Ok((propmask, caption))
    })?;
    if propmask & (1 << 10) != 0 {
        consume_guid_and_picture(stream)?;
    }
    if propmask & (1 << 12) != 0 {
        consume_guid_and_picture(stream)?;
    }
    consume_text_props(stream)?;
    Ok(caption)
}

fn consume_scroll_bar_control(stream: &mut ExtendedStream) -> FResult<()> {
    let propmask = simple_mask(stream, "LabelControl (versions)")?;
    if propmask & (1 << 16) != 0 {
        consume_guid_and_picture(stream)?;
    }
    Ok(())
}

/// `extract_OleFormVariables`: the variables of the form storage at the given path.
pub fn extract_ole_form_variables(ole: &dyn OleFileLike, stream_dir: &str) -> FResult<Vec<FormVariable>> {
    let f_path = format!("{}/f", stream_dir);
    let f_data = ole.openstream(&f_path).map_err(|e| FormError::Other(e.into()))?;
    let mut control = ExtendedStream::new(&f_data, &f_path);
    let mut variables = consume_form_control(&mut control)?;
    let o_path = format!("{}/o", stream_dir);
    let o_data = ole.openstream(&o_path).map_err(|e| FormError::Other(e.into()))?;
    let mut data = ExtendedStream::new(&o_data, &o_path);
    for var in variables.iter_mut() {
        match var.clsid_cache_index {
            // `consume_FormControl(data)` creates a generator that is never run, so nothing is
            // read; see bugs/office-vba.md.
            7 | 14 | 57 => {}
            12 => consume_image_control(&mut data)?,
            15 | 23..=28 => {
                let (value, caption, group_name) = consume_morph_data_control(&mut data)?;
                var.value = value;
                var.caption = caption;
                var.group_name = Some(group_name);
            }
            16 => consume_spin_button_control(&mut data)?,
            17 => consume_command_button_control(&mut data)?,
            18 => consume_tab_strip_control(&mut data)?,
            21 => var.caption = FormValue::Bytes(consume_label_control(&mut data)?),
            47 => consume_scroll_bar_control(&mut data)?,
            _ => break,
        }
    }
    Ok(variables)
}

impl From<FormError> for Error {
    fn from(error: FormError) -> Error {
        match error {
            FormError::Parsing(m) => Error::Value(m),
            FormError::Other(e) => e,
        }
    }
}
