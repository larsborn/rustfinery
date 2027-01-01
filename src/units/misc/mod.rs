//! Units of the group `misc`.

pub mod autoxor;
pub mod datefix;
pub mod drp;
#[cfg(all(feature = "formats", feature = "formats-archive", feature = "formats-office"))]
pub mod meow;
pub mod nop;
pub mod run;
pub mod unq;
pub mod urlfix;
pub mod xkey;

// The text helpers are shared with the group `strings`; neither group depends on the other.
#[path = "../strings/text.rs"]
mod text;

crate::units::unit_entries! {
    "autoxor" => autoxor::Autoxor,
    "datefix" => datefix::Datefix,
    "drp" => drp::Drp,
    #[cfg(all(feature = "formats", feature = "formats-archive", feature = "formats-office"))]
    "meow" => meow::Meow,
    "nop" => nop::Nop,
    "run" => run::Run,
    "unq" => unq::Unq,
    "urlfix" => urlfix::Urlfix,
    "xkey" => xkey::Xkey,
}
