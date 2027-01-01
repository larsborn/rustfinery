//! WebP decoding with the results of libwebp 1.6.0 as Pillow uses it (`WebPAnimDecoder` with
//! `MODE_RGBA`, no threads): port of `src/dec/webp_dec.c` (header parsing and `WebPDecode`),
//! `src/demux/demux.c` and `src/demux/anim_decode.c`; the codecs are in [`vp8`], [`vp8l`]
//! and [`alpha`]. Self-contained (std only).

pub mod alpha;
mod tables;
pub mod vp8;
pub mod vp8l;

use std::fmt;

/// `VP8StatusCode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    OutOfMemory,
    InvalidParam,
    BitstreamError,
    UnsupportedFeature,
    Suspended,
    UserAbort,
    NotEnoughData,
}

/// A decoding failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub status: Status,
    pub message: &'static str,
}

impl DecodeError {
    fn new(status: Status, message: &'static str) -> Self {
        DecodeError { status, message }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:?})", self.message, self.status)
    }
}

impl std::error::Error for DecodeError {}

const TAG_SIZE: usize = 4;
const CHUNK_HEADER_SIZE: usize = 8;
const RIFF_HEADER_SIZE: usize = 12;
const ANMF_CHUNK_SIZE: u32 = 16;
const ANIM_CHUNK_SIZE: u32 = 6;
const VP8X_CHUNK_SIZE: u32 = 10;
const MAX_CHUNK_PAYLOAD: u32 = !0u32 - CHUNK_HEADER_SIZE as u32 - 1;
const MAX_IMAGE_AREA: u64 = 1 << 32;

const ANIMATION_FLAG: u32 = 0x02;
const XMP_FLAG: u32 = 0x04;
const EXIF_FLAG: u32 = 0x08;
const ALPHA_FLAG: u32 = 0x10;
const ICCP_FLAG: u32 = 0x20;
const ALL_VALID_FLAGS: u32 = 0x3e;

#[inline]
fn le16(d: &[u8], o: usize) -> u32 {
    d[o] as u32 | ((d[o + 1] as u32) << 8)
}
#[inline]
fn le24(d: &[u8], o: usize) -> u32 {
    le16(d, o) | ((d[o + 2] as u32) << 16)
}
#[inline]
fn le32(d: &[u8], o: usize) -> u32 {
    le24(d, o) | ((d[o + 3] as u32) << 24)
}

/// `WebPBitstreamFeatures`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    pub width: i32,
    pub height: i32,
    pub has_alpha: bool,
    pub has_animation: bool,
    /// 0 = undefined/mixed, 1 = lossy, 2 = lossless.
    pub format: i32,
}

/// `WebPHeaderStructure` (the parts used).
#[derive(Default)]
struct Headers {
    offset: usize,
    alpha: Option<(usize, usize)>, // offset and size of the ALPH payload
    compressed_size: usize,
    is_lossless: bool,
    has_animation: bool,
}

/// `ParseHeadersInternal`; `want_headers` corresponds to `headers != NULL` (then
/// `have_all_data` is 1).
fn parse_headers_internal(data: &[u8], want_headers: bool) -> Result<(Features, Headers), Status> {
    let mut feat = Features::default();
    let mut hdrs = Headers::default();
    let have_all_data = want_headers;
    let mut canvas_width = 0i32;
    let mut canvas_height = 0i32;
    let mut image_width;
    let mut image_height;
    let mut found_vp8x = false;
    let mut pos = 0usize; // current start
    let mut size = data.len();
    let mut riff_size = 0usize;

    if data.len() < RIFF_HEADER_SIZE {
        return Err(Status::NotEnoughData);
    }
    // ParseRIFF
    if data.len() >= RIFF_HEADER_SIZE && &data[0..4] == b"RIFF" {
        if &data[8..12] != b"WEBP" {
            return Err(Status::BitstreamError);
        }
        let sz = le32(data, 4);
        if sz < (TAG_SIZE + CHUNK_HEADER_SIZE) as u32 || sz > MAX_CHUNK_PAYLOAD {
            return Err(Status::BitstreamError);
        }
        if have_all_data && (sz as usize) > size - CHUNK_HEADER_SIZE {
            return Err(Status::NotEnoughData);
        }
        riff_size = sz as usize;
        pos += RIFF_HEADER_SIZE;
        size -= RIFF_HEADER_SIZE;
    }
    let found_riff = riff_size > 0;

    let status: Status;
    'ret: {
        // ParseVP8X
        let mut flags = 0u32;
        if size < CHUNK_HEADER_SIZE {
            return Err(Status::NotEnoughData);
        }
        if &data[pos..pos + 4] == b"VP8X" {
            let chunk_size = le32(data, pos + 4);
            if chunk_size != VP8X_CHUNK_SIZE {
                return Err(Status::BitstreamError);
            }
            if size < CHUNK_HEADER_SIZE + VP8X_CHUNK_SIZE as usize {
                return Err(Status::NotEnoughData);
            }
            flags = le32(data, pos + 8);
            let w = 1 + le24(data, pos + 12) as i64;
            let h = 1 + le24(data, pos + 15) as i64;
            if (w * h) as u64 >= MAX_IMAGE_AREA {
                return Err(Status::BitstreamError);
            }
            canvas_width = w as i32;
            canvas_height = h as i32;
            pos += CHUNK_HEADER_SIZE + VP8X_CHUNK_SIZE as usize;
            size -= CHUNK_HEADER_SIZE + VP8X_CHUNK_SIZE as usize;
            found_vp8x = true;
        }
        let animation_present = flags & ANIMATION_FLAG != 0;
        if !found_riff && found_vp8x {
            return Err(Status::BitstreamError);
        }
        feat.has_alpha = flags & ALPHA_FLAG != 0;
        feat.has_animation = animation_present;
        hdrs.has_animation = animation_present;
        feat.format = 0;
        image_width = canvas_width;
        image_height = canvas_height;
        if found_vp8x && animation_present && !want_headers {
            status = Status::Ok;
            break 'ret;
        }
        if size < TAG_SIZE {
            status = Status::NotEnoughData;
            break 'ret;
        }
        // ParseOptionalChunks
        if (found_riff && found_vp8x) || (!found_riff && !found_vp8x && &data[pos..pos + 4] == b"ALPH") {
            let mut buf = pos;
            let mut buf_size = size;
            let mut total_size = (TAG_SIZE + CHUNK_HEADER_SIZE) as u32 + VP8X_CHUNK_SIZE;
            let st = loop {
                pos = buf;
                size = buf_size;
                if buf_size < CHUNK_HEADER_SIZE {
                    break Status::NotEnoughData;
                }
                let chunk_size = le32(data, buf + TAG_SIZE);
                if chunk_size > MAX_CHUNK_PAYLOAD {
                    break Status::BitstreamError;
                }
                let disk_chunk_size = (CHUNK_HEADER_SIZE as u32 + chunk_size + 1) & !1u32;
                total_size = total_size.wrapping_add(disk_chunk_size);
                if riff_size > 0 && (total_size as usize) > riff_size {
                    break Status::BitstreamError;
                }
                let tag = &data[buf..buf + 4];
                if tag == b"VP8 " || tag == b"VP8L" {
                    break Status::Ok;
                }
                if buf_size < disk_chunk_size as usize {
                    break Status::NotEnoughData;
                }
                if tag == b"ALPH" {
                    hdrs.alpha = Some((buf + CHUNK_HEADER_SIZE, chunk_size as usize));
                }
                buf += disk_chunk_size as usize;
                buf_size -= disk_chunk_size as usize;
            };
            if st != Status::Ok {
                status = st;
                break 'ret;
            }
        }
        // ParseVP8Header
        {
            if size < CHUNK_HEADER_SIZE {
                status = Status::NotEnoughData;
                break 'ret;
            }
            let tag = &data[pos..pos + 4];
            let is_vp8 = tag == b"VP8 ";
            let is_vp8l = tag == b"VP8L";
            let minimal_size = TAG_SIZE + CHUNK_HEADER_SIZE;
            if is_vp8 || is_vp8l {
                let sz = le32(data, pos + 4) as usize;
                if riff_size >= minimal_size && sz > riff_size - minimal_size {
                    return Err(Status::BitstreamError);
                }
                if have_all_data && sz > size - CHUNK_HEADER_SIZE {
                    status = Status::NotEnoughData;
                    break 'ret;
                }
                hdrs.compressed_size = sz;
                pos += CHUNK_HEADER_SIZE;
                size -= CHUNK_HEADER_SIZE;
                hdrs.is_lossless = is_vp8l;
            } else {
                hdrs.is_lossless = vp8l::check_signature(&data[pos..pos + size]);
                hdrs.compressed_size = size;
            }
        }
        if hdrs.compressed_size as u64 > MAX_CHUNK_PAYLOAD as u64 {
            return Err(Status::BitstreamError);
        }
        if !animation_present {
            feat.format = if hdrs.is_lossless { 2 } else { 1 };
        }
        let rest = &data[pos..pos + size];
        if !hdrs.is_lossless {
            if size < vp8::VP8_FRAME_HEADER_SIZE {
                status = Status::NotEnoughData;
                break 'ret;
            }
            match vp8::get_info(rest, hdrs.compressed_size) {
                Some((w, h)) => {
                    image_width = w;
                    image_height = h;
                }
                None => return Err(Status::BitstreamError),
            }
        } else {
            if size < vp8l::VP8L_FRAME_HEADER_SIZE {
                status = Status::NotEnoughData;
                break 'ret;
            }
            match vp8l::get_info(rest) {
                Some((w, h, a)) => {
                    image_width = w;
                    image_height = h;
                    feat.has_alpha = a;
                }
                None => return Err(Status::BitstreamError),
            }
        }
        if found_vp8x && (canvas_width != image_width || canvas_height != image_height) {
            return Err(Status::BitstreamError);
        }
        hdrs.offset = pos;
        status = Status::Ok;
    }
    if status == Status::Ok || (status == Status::NotEnoughData && found_vp8x && !want_headers) {
        feat.has_alpha |= hdrs.alpha.is_some();
        feat.width = image_width;
        feat.height = image_height;
        Ok((feat, hdrs))
    } else {
        Err(status)
    }
}

/// `WebPGetFeatures`.
pub fn get_features(data: &[u8]) -> Result<Features, DecodeError> {
    parse_headers_internal(data, false).map(|(f, _)| f).map_err(|s| DecodeError::new(s, "WebPGetFeatures failed"))
}

/// `WebPDecode` of one frame into an RGBA buffer: returns (width, height, pixels).
fn webp_decode(data: &[u8]) -> Result<(usize, usize, Vec<u8>), DecodeError> {
    // GetFeatures
    if let Err(s) = parse_headers_internal(data, false) {
        let s = if s == Status::NotEnoughData { Status::BitstreamError } else { s };
        return Err(DecodeError::new(s, "WebPGetFeatures failed"));
    }
    // DecodeInto: WebPParseHeaders
    let hdrs = match parse_headers_internal(data, true) {
        Ok((_, h)) => {
            if h.has_animation {
                return Err(DecodeError::new(Status::UnsupportedFeature, "animated bitstream"));
            }
            h
        }
        Err(s) => {
            // WebPParseHeaders: animation has precedence over NOT_ENOUGH_DATA only when the
            // animation flag was seen, which needs a successful parse; report as is.
            return Err(DecodeError::new(s, "WebPParseHeaders failed"));
        }
    };
    let body = &data[hdrs.offset..];
    if !hdrs.is_lossless {
        let alpha = hdrs.alpha.map(|(o, n)| &data[o..o + n]);
        vp8::decode(body, alpha).map_err(|s| DecodeError::new(s, "VP8 decoding failed"))
    } else {
        let (mut dec, w, h) = vp8l::decode_header(body).map_err(|s| DecodeError::new(s, "VP8L header decoding failed"))?;
        let mut out = vec![0u8; w as usize * h as usize * 4];
        dec.decode_image(w, h, &mut out, w as usize * 4).map_err(|s| DecodeError::new(s, "VP8L decoding failed"))?;
        Ok((w as usize, h as usize, out))
    }
}

// ---------------------------------------------------------------------------------------------
// Demuxer

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParseStatus {
    Ok,
    NeedMoreData,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DemuxState {
    ParsingHeader,
    ParsedHeader,
    Done,
}

#[derive(Clone, Copy, Default, Debug)]
struct ChunkData {
    offset: usize,
    size: usize,
}

#[derive(Clone, Copy, Default, Debug)]
struct Frame {
    x_offset: i32,
    y_offset: i32,
    width: i32,
    height: i32,
    has_alpha: bool,
    duration: i32,
    dispose_background: bool,
    no_blend: bool,
    frame_num: i32,
    complete: bool,
    img_components: [ChunkData; 2],
}

struct MemBuffer {
    start: usize,
    end: usize,
    riff_end: usize,
    buf_size: usize,
}

impl MemBuffer {
    fn data_size(&self) -> usize {
        self.end - self.start
    }
    fn size_is_invalid(&self, size: usize) -> bool {
        size > self.riff_end - self.start
    }
}

struct Demuxer<'a> {
    buf: &'a [u8],
    mem: MemBuffer,
    state: DemuxState,
    is_ext_format: bool,
    feature_flags: u32,
    canvas_width: i32,
    canvas_height: i32,
    loop_count: i32,
    bgcolor: u32,
    num_frames: i32,
    frames: Vec<Frame>,
    chunks: Vec<ChunkData>,
}

impl<'a> Demuxer<'a> {
    fn read_u8(&mut self) -> u32 {
        let v = self.buf[self.mem.start] as u32;
        self.mem.start += 1;
        v
    }
    fn read_le16s(&mut self) -> u32 {
        let v = le16(self.buf, self.mem.start);
        self.mem.start += 2;
        v
    }
    fn read_le24s(&mut self) -> u32 {
        let v = le24(self.buf, self.mem.start);
        self.mem.start += 3;
        v
    }
    fn read_le32(&mut self) -> u32 {
        let v = le32(self.buf, self.mem.start);
        self.mem.start += 4;
        v
    }

    fn add_frame(&mut self, frame: Frame) -> bool {
        if let Some(last) = self.frames.last() {
            if !last.complete {
                return false;
            }
        }
        self.frames.push(frame);
        true
    }

    fn store_frame(&mut self, frame_num: i32, min_size: u32, frame: &mut Frame) -> ParseStatus {
        let mut alpha_chunks = 0;
        let mut image_chunks = 0;
        let mut done = self.mem.data_size() < CHUNK_HEADER_SIZE || self.mem.data_size() < min_size as usize;
        let mut status = ParseStatus::Ok;
        if done {
            return ParseStatus::NeedMoreData;
        }
        loop {
            let chunk_start_offset = self.mem.start;
            let fourcc = self.read_le32();
            let payload_size = self.read_le32();
            if payload_size > MAX_CHUNK_PAYLOAD {
                return ParseStatus::Error;
            }
            let payload_size_padded = payload_size + (payload_size & 1);
            let payload_available = (payload_size_padded as usize).min(self.mem.data_size());
            let chunk_size = CHUNK_HEADER_SIZE + payload_available;
            if self.mem.size_is_invalid(payload_size_padded as usize) {
                return ParseStatus::Error;
            }
            if payload_size_padded as usize > self.mem.data_size() {
                status = ParseStatus::NeedMoreData;
            }
            let tag = fourcc.to_le_bytes();
            let mut goto_done = false;
            match &tag {
                b"ALPH" => {
                    if alpha_chunks == 0 {
                        alpha_chunks += 1;
                        frame.img_components[1] = ChunkData { offset: chunk_start_offset, size: chunk_size };
                        frame.has_alpha = true;
                        frame.frame_num = frame_num;
                        self.mem.start += payload_available;
                    } else {
                        goto_done = true;
                    }
                }
                b"VP8L" | b"VP8 " => {
                    if &tag == b"VP8L" && alpha_chunks > 0 {
                        return ParseStatus::Error;
                    }
                    if image_chunks == 0 {
                        let r = parse_headers_internal(&self.buf[chunk_start_offset..chunk_start_offset + chunk_size], false);
                        match r {
                            Err(Status::NotEnoughData) if status == ParseStatus::NeedMoreData => return ParseStatus::NeedMoreData,
                            Err(_) => return ParseStatus::Error,
                            Ok((features, _)) => {
                                image_chunks += 1;
                                frame.img_components[0] = ChunkData { offset: chunk_start_offset, size: chunk_size };
                                frame.width = features.width;
                                frame.height = features.height;
                                frame.has_alpha |= features.has_alpha;
                                frame.frame_num = frame_num;
                                frame.complete = status == ParseStatus::Ok;
                                self.mem.start += payload_available;
                            }
                        }
                    } else {
                        goto_done = true;
                    }
                }
                _ => goto_done = true,
            }
            if goto_done {
                self.mem.start -= CHUNK_HEADER_SIZE;
                done = true;
            }
            if self.mem.start == self.mem.riff_end {
                done = true;
            } else if self.mem.data_size() < CHUNK_HEADER_SIZE {
                status = ParseStatus::NeedMoreData;
            }
            if done || status != ParseStatus::Ok {
                break;
            }
        }
        status
    }

    fn parse_animation_frame(&mut self, frame_chunk_size: u32) -> ParseStatus {
        let is_animation = self.feature_flags & ANIMATION_FLAG != 0;
        let anmf_payload_size = frame_chunk_size.wrapping_sub(ANMF_CHUNK_SIZE);
        // NewFrame
        if self.mem.size_is_invalid(ANMF_CHUNK_SIZE as usize) {
            return ParseStatus::Error;
        }
        if frame_chunk_size < ANMF_CHUNK_SIZE {
            return ParseStatus::Error;
        }
        if self.mem.data_size() < ANMF_CHUNK_SIZE as usize {
            return ParseStatus::NeedMoreData;
        }
        let mut frame = Frame {
            x_offset: 2 * self.read_le24s() as i32,
            y_offset: 2 * self.read_le24s() as i32,
            width: 1 + self.read_le24s() as i32,
            height: 1 + self.read_le24s() as i32,
            duration: self.read_le24s() as i32,
            ..Default::default()
        };
        let bits = self.read_u8();
        frame.dispose_background = bits & 1 != 0;
        frame.no_blend = bits & 2 != 0;
        if frame.width as u64 * frame.height as u64 >= MAX_IMAGE_AREA {
            return ParseStatus::Error;
        }
        let start_offset = self.mem.start;
        let mut status = self.store_frame(self.num_frames + 1, anmf_payload_size, &mut frame);
        if status != ParseStatus::Error && self.mem.start - start_offset > anmf_payload_size as usize {
            status = ParseStatus::Error;
        }
        if status != ParseStatus::Error && is_animation && frame.frame_num > 0 {
            if self.add_frame(frame) {
                self.num_frames += 1;
            } else {
                status = ParseStatus::Error;
            }
        }
        status
    }

    fn parse_single_image(&mut self) -> ParseStatus {
        if !self.frames.is_empty() {
            return ParseStatus::Error;
        }
        if self.mem.size_is_invalid(CHUNK_HEADER_SIZE) {
            return ParseStatus::Error;
        }
        if self.mem.data_size() < CHUNK_HEADER_SIZE {
            return ParseStatus::NeedMoreData;
        }
        let mut frame = Frame::default();
        let mut status = self.store_frame(1, 0, &mut frame);
        if status != ParseStatus::Error {
            let has_alpha = self.feature_flags & ALPHA_FLAG != 0;
            if !has_alpha && frame.img_components[1].size > 0 {
                frame.img_components[1] = ChunkData::default();
                frame.has_alpha = false;
            }
            if !self.is_ext_format && frame.width > 0 && frame.height > 0 {
                self.state = DemuxState::ParsedHeader;
                self.canvas_width = frame.width;
                self.canvas_height = frame.height;
                self.feature_flags |= if frame.has_alpha { ALPHA_FLAG } else { 0 };
            }
            if !self.add_frame(frame) {
                status = ParseStatus::Error;
            } else {
                self.num_frames = 1;
            }
        }
        status
    }

    fn parse_vp8x_chunks(&mut self) -> ParseStatus {
        let is_animation = self.feature_flags & ANIMATION_FLAG != 0;
        let mut anim_chunks = 0;
        let mut status;
        loop {
            let mut store_chunk = true;
            let chunk_start_offset = self.mem.start;
            let fourcc = self.read_le32();
            let chunk_size = self.read_le32();
            if chunk_size > MAX_CHUNK_PAYLOAD {
                return ParseStatus::Error;
            }
            let chunk_size_padded = chunk_size + (chunk_size & 1);
            if self.mem.size_is_invalid(chunk_size_padded as usize) {
                return ParseStatus::Error;
            }
            status = ParseStatus::Ok;
            let tag = fourcc.to_le_bytes();
            let mut skip = false;
            match &tag {
                b"VP8X" => return ParseStatus::Error,
                b"ALPH" | b"VP8 " | b"VP8L" => {
                    if anim_chunks > 0 || is_animation {
                        return ParseStatus::Error;
                    }
                    self.mem.start -= CHUNK_HEADER_SIZE;
                    status = self.parse_single_image();
                }
                b"ANIM" => {
                    if chunk_size_padded < ANIM_CHUNK_SIZE {
                        return ParseStatus::Error;
                    }
                    if self.mem.data_size() < chunk_size_padded as usize {
                        status = ParseStatus::NeedMoreData;
                    } else if anim_chunks == 0 {
                        anim_chunks += 1;
                        self.bgcolor = self.read_le32();
                        self.loop_count = self.read_le16s() as i32;
                        self.mem.start += (chunk_size_padded - ANIM_CHUNK_SIZE) as usize;
                    } else {
                        store_chunk = false;
                        skip = true;
                    }
                }
                b"ANMF" => {
                    if anim_chunks == 0 {
                        return ParseStatus::Error;
                    }
                    status = self.parse_animation_frame(chunk_size_padded);
                }
                b"ICCP" => {
                    store_chunk = self.feature_flags & ICCP_FLAG != 0;
                    skip = true;
                }
                b"EXIF" => {
                    store_chunk = self.feature_flags & EXIF_FLAG != 0;
                    skip = true;
                }
                b"XMP " => {
                    store_chunk = self.feature_flags & XMP_FLAG != 0;
                    skip = true;
                }
                _ => skip = true,
            }
            if skip {
                if chunk_size_padded as usize <= self.mem.data_size() {
                    if store_chunk {
                        self.chunks.push(ChunkData { offset: chunk_start_offset, size: CHUNK_HEADER_SIZE + chunk_size as usize });
                    }
                    self.mem.start += chunk_size_padded as usize;
                } else {
                    status = ParseStatus::NeedMoreData;
                }
            }
            if self.mem.start == self.mem.riff_end {
                break;
            } else if self.mem.data_size() < CHUNK_HEADER_SIZE {
                status = ParseStatus::NeedMoreData;
            }
            if status != ParseStatus::Ok {
                break;
            }
        }
        status
    }

    fn parse_vp8x(&mut self) -> ParseStatus {
        if self.mem.data_size() < CHUNK_HEADER_SIZE {
            return ParseStatus::NeedMoreData;
        }
        self.is_ext_format = true;
        self.mem.start += TAG_SIZE;
        let mut vp8x_size = self.read_le32();
        if vp8x_size > MAX_CHUNK_PAYLOAD || vp8x_size < VP8X_CHUNK_SIZE {
            return ParseStatus::Error;
        }
        vp8x_size += vp8x_size & 1;
        if self.mem.size_is_invalid(vp8x_size as usize) {
            return ParseStatus::Error;
        }
        if self.mem.data_size() < vp8x_size as usize {
            return ParseStatus::NeedMoreData;
        }
        self.feature_flags = self.read_u8();
        self.mem.start += 3;
        self.canvas_width = 1 + self.read_le24s() as i32;
        self.canvas_height = 1 + self.read_le24s() as i32;
        if self.canvas_width as u64 * self.canvas_height as u64 >= MAX_IMAGE_AREA {
            return ParseStatus::Error;
        }
        self.mem.start += (vp8x_size - VP8X_CHUNK_SIZE) as usize;
        self.state = DemuxState::ParsedHeader;
        if self.mem.size_is_invalid(CHUNK_HEADER_SIZE) {
            return ParseStatus::Error;
        }
        if self.mem.data_size() < CHUNK_HEADER_SIZE {
            return ParseStatus::NeedMoreData;
        }
        self.parse_vp8x_chunks()
    }

    fn is_valid_simple_format(&self) -> bool {
        if self.state == DemuxState::ParsingHeader {
            return true;
        }
        if self.canvas_width <= 0 || self.canvas_height <= 0 {
            return false;
        }
        let frame = match self.frames.first() {
            None => return false,
            Some(f) => f,
        };
        frame.width > 0 && frame.height > 0
    }

    fn is_valid_extended_format(&self) -> bool {
        let is_animation = self.feature_flags & ANIMATION_FLAG != 0;
        if self.state == DemuxState::ParsingHeader {
            return true;
        }
        if self.canvas_width <= 0 || self.canvas_height <= 0 {
            return false;
        }
        if self.loop_count < 0 {
            return false;
        }
        if self.state == DemuxState::Done && self.frames.is_empty() {
            return false;
        }
        if self.feature_flags & !ALL_VALID_FLAGS != 0 {
            return false;
        }
        for (k, f) in self.frames.iter().enumerate() {
            let image = f.img_components[0];
            let alpha = f.img_components[1];
            if !is_animation && f.frame_num > 1 {
                return false;
            }
            if f.complete {
                if alpha.size == 0 && image.size == 0 {
                    return false;
                }
                if alpha.size > 0 && alpha.offset > image.offset {
                    return false;
                }
                if f.width <= 0 || f.height <= 0 {
                    return false;
                }
            } else {
                if self.state == DemuxState::Done {
                    return false;
                }
                if alpha.size > 0 && image.size > 0 && alpha.offset > image.offset {
                    return false;
                }
                if k + 1 < self.frames.len() {
                    return false;
                }
            }
            if f.width > 0 && f.height > 0 {
                let ok = if !is_animation {
                    f.x_offset == 0 && f.y_offset == 0 && f.width == self.canvas_width && f.height == self.canvas_height
                } else {
                    f.x_offset >= 0 && f.y_offset >= 0 && f.width + f.x_offset <= self.canvas_width && f.height + f.y_offset <= self.canvas_height
                };
                if !ok {
                    return false;
                }
            }
        }
        true
    }

    /// `WebPDemux` (no partial data).
    fn new(data: &'a [u8]) -> Option<Demuxer<'a>> {
        if data.is_empty() {
            return None;
        }
        let mut mem = MemBuffer { start: 0, end: data.len(), riff_end: 0, buf_size: data.len() };
        // ReadHeader
        let header_status = {
            let min_size = RIFF_HEADER_SIZE + CHUNK_HEADER_SIZE;
            if mem.data_size() < min_size {
                ParseStatus::NeedMoreData
            } else if &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
                ParseStatus::Error
            } else {
                let riff_size = le32(data, 4);
                if riff_size < CHUNK_HEADER_SIZE as u32 || riff_size > MAX_CHUNK_PAYLOAD {
                    ParseStatus::Error
                } else {
                    mem.riff_end = riff_size as usize + CHUNK_HEADER_SIZE;
                    if mem.buf_size > mem.riff_end {
                        mem.buf_size = mem.riff_end;
                        mem.end = mem.riff_end;
                    }
                    mem.start += RIFF_HEADER_SIZE;
                    ParseStatus::Ok
                }
            }
        };
        let mut dmux = Demuxer {
            buf: data,
            mem,
            state: DemuxState::ParsingHeader,
            is_ext_format: false,
            feature_flags: 0,
            canvas_width: -1,
            canvas_height: -1,
            loop_count: 1,
            bgcolor: 0xffff_ffff,
            num_frames: 0,
            frames: Vec::new(),
            chunks: Vec::new(),
        };
        if header_status != ParseStatus::Ok {
            if header_status == ParseStatus::Error {
                // CreateRawImageDemuxer
                if let Ok((features, _)) = parse_headers_internal(data, false) {
                    let frame = Frame {
                        img_components: [ChunkData { offset: 0, size: data.len() }, ChunkData::default()],
                        width: features.width,
                        height: features.height,
                        has_alpha: features.has_alpha,
                        frame_num: 1,
                        complete: true,
                        ..Default::default()
                    };
                    dmux.mem = MemBuffer { start: 0, end: data.len(), riff_end: 0, buf_size: data.len() };
                    dmux.frames.push(frame);
                    dmux.state = DemuxState::Done;
                    dmux.canvas_width = frame.width;
                    dmux.canvas_height = frame.height;
                    dmux.feature_flags |= if frame.has_alpha { ALPHA_FLAG } else { 0 };
                    dmux.num_frames = 1;
                    return Some(dmux);
                }
            }
            return None;
        }
        let partial = dmux.mem.buf_size < dmux.mem.riff_end;
        if partial {
            return None;
        }
        let tag = &data[dmux.mem.start..dmux.mem.start + 4];
        let mut status = ParseStatus::Error;
        let kind = match tag {
            b"VP8 " | b"VP8L" => 1,
            b"VP8X" => 2,
            _ => 0,
        };
        if kind != 0 {
            status = if kind == 1 { dmux.parse_single_image() } else { dmux.parse_vp8x() };
            if status == ParseStatus::Ok {
                dmux.state = DemuxState::Done;
            }
            if status == ParseStatus::NeedMoreData && !partial {
                status = ParseStatus::Error;
            }
            if status != ParseStatus::Error {
                let valid = if kind == 1 { dmux.is_valid_simple_format() } else { dmux.is_valid_extended_format() };
                if !valid {
                    status = ParseStatus::Error;
                }
            }
        }
        if status == ParseStatus::Error {
            return None;
        }
        Some(dmux)
    }

    fn get_frame(&self, frame_num: i32) -> Option<&Frame> {
        self.frames.iter().find(|f| f.frame_num == frame_num)
    }

    /// `GetFramePayload`: offset and size of the frame data.
    fn frame_payload(&self, frame: &Frame) -> (usize, usize) {
        let image = frame.img_components[0];
        let alpha = frame.img_components[1];
        let mut start_offset = image.offset;
        let mut data_size = image.size;
        if alpha.size > 0 {
            let inter_size = if image.offset > 0 { image.offset - (alpha.offset + alpha.size) } else { 0 };
            start_offset = alpha.offset;
            data_size += alpha.size + inter_size;
        }
        (start_offset, data_size)
    }

    /// `WebPDemuxGetChunk(dmux, fourcc, 1)`: the payload.
    fn get_chunk(&self, fourcc: &[u8; 4]) -> Option<&'a [u8]> {
        let c = self.chunks.iter().find(|c| &self.buf[c.offset..c.offset + 4] == fourcc)?;
        Some(&self.buf[c.offset + CHUNK_HEADER_SIZE..c.offset + c.size])
    }
}

// ---------------------------------------------------------------------------------------------
// Animation decoder

/// `WebPAnimInfo`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnimInfo {
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub loop_count: u32,
    pub bgcolor: u32,
    pub frame_count: u32,
}

#[derive(Clone, Copy, Default)]
struct Iter {
    frame_num: i32,
    x_offset: i32,
    y_offset: i32,
    width: i32,
    height: i32,
    has_alpha: bool,
    duration: i32,
    dispose_background: bool,
    no_blend: bool,
}

/// `WebPAnimDecoder` with `MODE_RGBA` output.
pub struct AnimDecoder<'a> {
    demux: Demuxer<'a>,
    info: AnimInfo,
    curr_frame: Vec<u8>,
    prev_frame_disposed: Vec<u8>,
    prev_frame_timestamp: i32,
    prev_iter: Iter,
    prev_frame_was_keyframe: bool,
    next_frame: i32,
}

fn blend_pixel_non_premult(src: u32, dst: u32) -> u32 {
    let src_a = (src >> 24) & 0xff;
    if src_a == 0 {
        return dst;
    }
    let dst_a = (dst >> 24) & 0xff;
    let dst_factor_a = ((dst_a * (256 - src_a)) >> 8) & 0xff;
    let blend_a = (src_a + dst_factor_a) & 0xff;
    let scale = (1u32 << 24) / blend_a;
    let ch = |shift: u32| -> u32 {
        let s = (src >> shift) & 0xff;
        let d = (dst >> shift) & 0xff;
        let blend_unscaled = s * src_a + d * dst_factor_a;
        (blend_unscaled.wrapping_mul(scale) >> 24) & 0xff
    };
    ch(0) | (ch(8) << 8) | (ch(16) << 16) | (blend_a << 24)
}

fn blend_row(cur: &mut [u8], prev: &[u8], offset: usize, num_pixels: usize) {
    for i in offset..offset + num_pixels {
        let s = u32::from_le_bytes([cur[4 * i], cur[4 * i + 1], cur[4 * i + 2], cur[4 * i + 3]]);
        if (s >> 24) & 0xff != 0xff {
            let d = u32::from_le_bytes([prev[4 * i], prev[4 * i + 1], prev[4 * i + 2], prev[4 * i + 3]]);
            cur[4 * i..4 * i + 4].copy_from_slice(&blend_pixel_non_premult(s, d).to_le_bytes());
        }
    }
}

impl<'a> AnimDecoder<'a> {
    /// `WebPAnimDecoderNew`.
    pub fn new(data: &'a [u8]) -> Result<Self, DecodeError> {
        get_features(data)?;
        let demux = Demuxer::new(data).ok_or(DecodeError::new(Status::BitstreamError, "WebPDemux failed"))?;
        let info = AnimInfo {
            canvas_width: demux.canvas_width as u32,
            canvas_height: demux.canvas_height as u32,
            loop_count: demux.loop_count as u32,
            bgcolor: demux.bgcolor,
            frame_count: demux.num_frames as u32,
        };
        let n = info.canvas_width as usize * info.canvas_height as usize * 4;
        Ok(AnimDecoder {
            demux,
            info,
            curr_frame: vec![0; n],
            prev_frame_disposed: vec![0; n],
            prev_frame_timestamp: 0,
            prev_iter: Iter::default(),
            prev_frame_was_keyframe: false,
            next_frame: 1,
        })
    }

    pub fn info(&self) -> &AnimInfo {
        &self.info
    }

    /// `WebPDemuxGetChunk(demux, fourcc, 1)`.
    pub fn get_chunk(&self, fourcc: &[u8; 4]) -> Option<&'a [u8]> {
        self.demux.get_chunk(fourcc)
    }

    pub fn has_more_frames(&self) -> bool {
        self.next_frame <= self.info.frame_count as i32
    }

    pub fn reset(&mut self) {
        self.prev_frame_timestamp = 0;
        self.prev_iter = Iter::default();
        self.prev_frame_was_keyframe = false;
        self.next_frame = 1;
    }

    /// `WebPAnimDecoderGetNext`: the RGBA canvas and the timestamp.
    pub fn get_next(&mut self) -> Result<(&[u8], i32), DecodeError> {
        if !self.has_more_frames() {
            return Err(DecodeError::new(Status::InvalidParam, "no more frames"));
        }
        let width = self.info.canvas_width as i32;
        let height = self.info.canvas_height as i32;
        // WebPDemuxGetFrame
        let frame_num = self.next_frame;
        let frame = match (frame_num <= self.demux.num_frames).then(|| self.demux.get_frame(frame_num)).flatten() {
            Some(f) => *f,
            None => return Err(DecodeError::new(Status::InvalidParam, "frame not found")),
        };
        let (payload_off, payload_size) = self.demux.frame_payload(&frame);
        let iter = Iter {
            frame_num: frame.frame_num,
            x_offset: frame.x_offset,
            y_offset: frame.y_offset,
            width: frame.width,
            height: frame.height,
            has_alpha: frame.has_alpha,
            duration: frame.duration,
            dispose_background: frame.dispose_background,
            no_blend: frame.no_blend,
        };
        let timestamp = self.prev_frame_timestamp.wrapping_add(iter.duration);
        let prev = self.prev_iter;
        let is_full = |w: i32, h: i32| w == width && h == height;
        let is_key_frame = if iter.frame_num == 1 {
            true
        } else if (!iter.has_alpha || iter.no_blend) && is_full(iter.width, iter.height) {
            true
        } else {
            prev.dispose_background && (is_full(prev.width, prev.height) || self.prev_frame_was_keyframe)
        };
        if is_key_frame {
            self.curr_frame.fill(0);
        } else {
            self.curr_frame.copy_from_slice(&self.prev_frame_disposed);
        }
        // Decode.
        {
            let input = &self.demux.buf[payload_off..payload_off + payload_size];
            let (w, h, rgba) = webp_decode(input)?;
            let stride = width as usize * 4;
            let out_offset = iter.y_offset as usize * stride + iter.x_offset as usize * 4;
            // WebPAllocateDecBuffer checks with the external memory of the frame rectangle.
            let size = iter.height as u64 * stride as u64;
            if stride < w * 4 || (stride as u64 * (h as u64 - 1) + w as u64 * 4) > size {
                return Err(DecodeError::new(Status::InvalidParam, "output buffer too small"));
            }
            for y in 0..h {
                let o = out_offset + y * stride;
                self.curr_frame[o..o + w * 4].copy_from_slice(&rgba[y * w * 4..(y + 1) * w * 4]);
            }
        }
        if iter.frame_num > 1 && !iter.no_blend && !is_key_frame {
            let cw = width as usize;
            if !prev.dispose_background {
                for y in 0..iter.height {
                    let offset = (iter.y_offset + y) as usize * cw + iter.x_offset as usize;
                    blend_row(&mut self.curr_frame, &self.prev_frame_disposed, offset, iter.width as usize);
                }
            } else {
                for y in 0..iter.height {
                    let canvas_y = iter.y_offset + y;
                    // FindBlendRangeAtRow
                    let src_max_x = iter.x_offset + iter.width;
                    let dst_max_x = prev.x_offset + prev.width;
                    let dst_max_y = prev.y_offset + prev.height;
                    let (mut left1, mut width1, mut left2, mut width2) = (-1, 0, -1, 0);
                    if canvas_y < prev.y_offset || canvas_y >= dst_max_y || iter.x_offset >= dst_max_x || src_max_x <= prev.x_offset {
                        left1 = iter.x_offset;
                        width1 = iter.width;
                    } else {
                        if iter.x_offset < prev.x_offset {
                            left1 = iter.x_offset;
                            width1 = prev.x_offset - iter.x_offset;
                        }
                        if src_max_x > dst_max_x {
                            left2 = dst_max_x;
                            width2 = src_max_x - dst_max_x;
                        }
                    }
                    if width1 > 0 {
                        let offset1 = canvas_y as usize * cw + left1 as usize;
                        blend_row(&mut self.curr_frame, &self.prev_frame_disposed, offset1, width1 as usize);
                    }
                    if width2 > 0 {
                        let offset2 = canvas_y as usize * cw + left2 as usize;
                        blend_row(&mut self.curr_frame, &self.prev_frame_disposed, offset2, width2 as usize);
                    }
                }
            }
        }
        self.prev_frame_timestamp = timestamp;
        self.prev_iter = iter;
        self.prev_frame_was_keyframe = is_key_frame;
        self.prev_frame_disposed.copy_from_slice(&self.curr_frame);
        if iter.dispose_background {
            let stride = width as usize * 4;
            for j in 0..iter.height as usize {
                let o = (iter.y_offset as usize + j) * stride + iter.x_offset as usize * 4;
                self.prev_frame_disposed[o..o + iter.width as usize * 4].fill(0);
            }
        }
        self.next_frame += 1;
        let _ = height;
        Ok((&self.curr_frame, timestamp))
    }
}
