//! Archive extractors: a port of `refinery.units.formats.archive.ArchiveUnit`.
//!
//! An archive unit is a path extractor with two more arguments: `-p` for a password and `-D`
//! for the name of the meta variable that receives the date of an item. Such a unit creates
//! its items with [`pack`], which sets the date variable.

use std::borrow::Cow;

use crate::args::Args;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::Item;
use crate::value::Value;

/// The passwords that archive units try when none is given: `ArchiveUnit.CommonPasswords`.
pub const COMMON_PASSWORDS: &[&str] = &[
    "infected",
    "virus",
    "malware",
    "dangerous",
    "flare",
    "1234",
    "123",
    "Infected",
    "infected!",
    "INFECTED",
    "notinfected",
    "unzip-me",
    "password",
];

/// The error `MultipleArchives`: the input contains more than one archive.
pub fn multiple_archives(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

/// The name of the meta variable that receives the date of an item: the argument `-D`.
pub fn date_variable(args: &Args) -> Result<String> {
    match args.opt_bytes("date")? {
        Some(name) => String::from_utf8(name.to_vec())
            .map_err(|_| Error::Value("the name of the date variable is not valid UTF-8".into())),
        None => Ok("date".to_string()),
    }
}

/// The password that was given with `-p`, or `None` if there is none.
pub fn password(args: &Args) -> Result<Option<String>> {
    match args.opt_bytes("pwd")? {
        Some(pwd) if !pwd.is_empty() => String::from_utf8(pwd.to_vec())
            .map(Some)
            .map_err(|_| Error::Value("the password is not valid UTF-8".into())),
        _ => Ok(None),
    }
}

/// Sets the date variable of an item: what `ArchiveUnit._pack` does with a date.
pub fn dated<'a>(args: &Args, item: Item<'a>, date: Option<DateTime>) -> Result<Item<'a>> {
    match date {
        Some(date) => Ok(item.with(date_variable(args)?, Value::Str(date.isoformat()))),
        None => Ok(item),
    }
}

/// An item with data that is available and an optional date: `ArchiveUnit._pack`.
pub fn pack<'a>(
    args: &Args,
    path: impl Into<String>,
    date: Option<DateTime>,
    data: impl Into<Cow<'a, [u8]>>,
) -> Result<Item<'a>> {
    dated(args, Item::new(path, data), date)
}

/// An item with lazy data and an optional date: `ArchiveUnit._pack` with a callable.
pub fn pack_lazy<'a>(
    args: &Args,
    path: impl Into<String>,
    date: Option<DateTime>,
    data: impl FnMut() -> Result<Vec<u8>> + 'a,
) -> Result<Item<'a>> {
    dated(args, Item::lazy(path, data), date)
}
