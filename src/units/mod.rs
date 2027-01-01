//! The implemented units, grouped like the packages of the reference implementation.
//!
//! Every group can be compiled on its own with a Cargo feature of the same name, so that work
//! on one group does not depend on the others building.

use crate::unit::Entry;

/// Declares the units of a group from their types.
macro_rules! unit_entries {
    ($($(#[$attr:meta])* $name:literal => $ty:ty),* $(,)?) => {
        pub static ENTRIES: &[$crate::unit::Entry] = &[
            $($(#[$attr])* $crate::unit::Entry { name: $name, new: || Box::new(<$ty>::default()) }),*
        ];
    };
}
pub(crate) use unit_entries;

#[cfg(feature = "blockwise")]
pub mod blockwise;
#[cfg(feature = "compression")]
pub mod compression;
#[cfg(any(feature = "crypto-cipher", feature = "crypto-hash", feature = "crypto-keyderive"))]
pub mod crypto;
#[cfg(feature = "encoding")]
pub mod encoding;
#[cfg(any(
    feature = "formats",
    feature = "formats-archive",
    feature = "formats-exe",
    feature = "formats-network",
    feature = "formats-office",
    feature = "formats-pe",
    feature = "formats-dotnet"
))]
pub mod formats;
#[cfg(feature = "malware")]
pub mod malware;
#[cfg(feature = "meta")]
pub mod meta;
#[cfg(feature = "misc")]
pub mod misc;
#[cfg(feature = "pattern")]
pub mod pattern;
#[cfg(any(
    feature = "scripting",
    feature = "scripting-bat",
    feature = "scripting-vba",
    feature = "scripting-php",
    feature = "scripting-au3",
    feature = "scripting-ps1",
    feature = "scripting-js"
))]
pub mod scripting;
#[cfg(feature = "sinks")]
pub mod sinks;
#[cfg(feature = "strings")]
pub mod strings;

/// All implemented units.
pub fn entries() -> impl Iterator<Item = &'static Entry> {
    let groups: Vec<&'static [Entry]> = vec![
        #[cfg(feature = "blockwise")]
        blockwise::ENTRIES,
        #[cfg(feature = "compression")]
        compression::ENTRIES,
        #[cfg(feature = "crypto-cipher")]
        crypto::cipher::ENTRIES,
        #[cfg(feature = "crypto-hash")]
        crypto::hash::ENTRIES,
        #[cfg(feature = "crypto-keyderive")]
        crypto::keyderive::ENTRIES,
        #[cfg(feature = "encoding")]
        encoding::ENTRIES,
        #[cfg(feature = "formats")]
        formats::general::ENTRIES,
        #[cfg(feature = "formats-archive")]
        formats::archive::ENTRIES,
        #[cfg(feature = "formats-exe")]
        formats::exe::ENTRIES,
        #[cfg(feature = "formats-network")]
        formats::network::ENTRIES,
        #[cfg(feature = "formats-office")]
        formats::office::ENTRIES,
        #[cfg(feature = "formats-pe")]
        formats::pe::ENTRIES,
        #[cfg(feature = "formats-dotnet")]
        formats::dotnet::ENTRIES,
        #[cfg(feature = "malware")]
        malware::ENTRIES,
        #[cfg(feature = "meta")]
        meta::ENTRIES,
        #[cfg(feature = "misc")]
        misc::ENTRIES,
        #[cfg(feature = "pattern")]
        pattern::ENTRIES,
        #[cfg(feature = "scripting")]
        scripting::general::ENTRIES,
        #[cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]
        scripting::defu::ENTRIES,
        #[cfg(feature = "scripting-bat")]
        scripting::bat::ENTRIES,
        #[cfg(feature = "scripting-vba")]
        scripting::vba::ENTRIES,
        #[cfg(feature = "scripting-php")]
        scripting::php::ENTRIES,
        #[cfg(feature = "scripting-au3")]
        scripting::au3::ENTRIES,
        #[cfg(feature = "scripting-ps1")]
        scripting::ps1::ENTRIES,
        #[cfg(feature = "scripting-js")]
        scripting::js::ENTRIES,
        #[cfg(feature = "sinks")]
        sinks::ENTRIES,
        #[cfg(feature = "strings")]
        strings::ENTRIES,
    ];
    groups.into_iter().flat_map(|group| group.iter())
}
