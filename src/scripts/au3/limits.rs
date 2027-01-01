//! The interpreter's line limits: a port of `refinery.lib.scripts.au3.limits`.

/// The most characters one physical line of AutoIt3 source holds.
pub const MAX_LINESIZE: usize = 4094;

/// The longest encoded spelling one literal piece may carry: behind a piece on its line stand
/// the widest separator that may follow it (` Step `), the continuation marker (` _`), and the
/// quotes that enclose the piece itself.
pub const MAX_PIECE_SPELLING: usize = MAX_LINESIZE - 6 - 2 - 2;
