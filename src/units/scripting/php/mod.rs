//! Scripting units for the language `php`.

pub mod dphp;

crate::units::unit_entries! {
    "dphp" => dphp::Dphp,
}
