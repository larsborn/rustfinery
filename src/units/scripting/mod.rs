//! Units of the group `scripting`, one part per scripting language; each part can be
//! compiled separately.

#[cfg(feature = "scripting")]
pub mod general;
#[cfg(any(
    feature = "scripting-vba",
    feature = "scripting-php",
    feature = "scripting-au3",
    feature = "scripting-ps1",
    feature = "scripting-js"
))]
pub mod common;
#[cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]
pub mod defu;
#[cfg(feature = "scripting-bat")]
pub mod bat;
#[cfg(feature = "scripting-vba")]
pub mod vba;
#[cfg(feature = "scripting-php")]
pub mod php;
#[cfg(feature = "scripting-au3")]
pub mod au3;
#[cfg(feature = "scripting-ps1")]
pub mod ps1;
#[cfg(feature = "scripting-js")]
pub mod js;
