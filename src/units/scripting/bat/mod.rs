//! Scripting units for the language `bat`.

pub mod cmdarg;
pub mod emulate;

crate::units::unit_entries! {
    "bat" => emulate::Bat,
    "batev" => emulate::Batev,
    "batfs" => emulate::Batfs,
    "cmdarg" => cmdarg::CmdArg,
}
