//! Units of the group `strings`.

pub mod basic;
pub mod bounds;
pub mod bruteforce;
pub mod case;
pub mod edit;
pub mod format;
pub mod ngrams;
pub mod pf;
pub mod pyformat;
pub mod repl;
pub mod stretch;
pub mod termfit;
pub mod text;
pub mod trim;

crate::units::unit_entries! {
    "bruteforce" => bruteforce::Bruteforce,
    "cca" => basic::Cca,
    "ccp" => basic::Ccp,
    "clower" => case::Clower,
    "cswap" => case::Cswap,
    "cupper" => case::Cupper,
    "edit" => edit::Edit,
    "ngrams" => ngrams::Ngrams,
    "pf" => pf::Pf,
    "rep" => basic::Rep,
    "repl" => repl::Repl,
    "snip" => basic::Snip,
    "stretch" => stretch::Stretch,
    "termfit" => termfit::Termfit,
    "trim" => trim::Trim,
}
