//! What a PowerShell error handler means, read off the tree alone: a port of
//! `refinery.lib.scripts.ps1.analysis.handlers`.

use std::collections::HashSet;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

/// `_CATCHES_EVERY_ERROR`.
const CATCHES_EVERY_ERROR: [&str; 4] = [
    "exception",
    "system.exception",
    "management.automation.runtimeexception",
    "system.management.automation.runtimeexception",
];

/// `names_every_error`.
pub fn names_every_error(name: &str) -> bool {
    let stripped = pystr::strip(name);
    stripped.is_empty() || CATCHES_EVERY_ERROR.contains(&pystr::lower(stripped).as_str())
}

/// `catch_takes_every_error`.
pub fn catch_takes_every_error(tree: &Ps1Tree, clause: NodeId) -> bool {
    match tree.kind(clause) {
        Ps1::CatchClause { types, filtered, .. } => !*filtered || types.iter().any(|name| names_every_error(name)),
        _ => false,
    }
}

/// `swallows_every_error`.
pub fn swallows_every_error(tree: &Ps1Tree, statement: NodeId) -> bool {
    match tree.kind(statement) {
        Ps1::TryCatchFinally { catch_clauses, .. } => catch_clauses.iter().any(|&c| catch_takes_every_error(tree, c)),
        _ => false,
    }
}

/// `handler_acts`: *handler* is a `Ps1CatchClause` or a `Ps1TrapStatement`.
pub fn handler_acts(tree: &Ps1Tree, handler: NodeId) -> bool {
    let (body, is_catch) = match tree.kind(handler) {
        Ps1::CatchClause { body, .. } => (*body, true),
        Ps1::TrapStatement { body, .. } => (*body, false),
        _ => return false,
    };
    let statements: &[NodeId] = body.and_then(|b| tree.kind(b).body_list()).unwrap_or(&[]);
    if is_catch {
        return !statements.is_empty();
    }
    for &statement in statements {
        if let Some(label) = tree.kind(statement).jump_label() {
            if label.is_some() {
                return true;
            }
            continue;
        }
        return true;
    }
    false
}

/// `declared_traps`.
pub fn declared_traps(tree: &Ps1Tree, statements: &[NodeId]) -> Vec<NodeId> {
    statements.iter().copied().filter(|&s| matches!(tree.kind(s), Ps1::TrapStatement { .. })).collect()
}

/// `Ps1TrapDisposition` (an `enum.Flag`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct TrapDisposition(pub u8);

impl TrapDisposition {
    pub const NONE: TrapDisposition = TrapDisposition(0);
    pub const RESUMES: TrapDisposition = TrapDisposition(1);
    pub const FALLS_THROUGH: TrapDisposition = TrapDisposition(2);
    pub const RETHROWS: TrapDisposition = TrapDisposition(4);

    /// `other in self`.
    pub fn contains(self, other: TrapDisposition) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn union(self, other: TrapDisposition) -> TrapDisposition {
        TrapDisposition(self.0 | other.0)
    }

    pub fn without(self, other: TrapDisposition) -> TrapDisposition {
        TrapDisposition(self.0 & !other.0)
    }
}

impl std::ops::BitOr for TrapDisposition {
    type Output = TrapDisposition;
    fn bitor(self, rhs: TrapDisposition) -> TrapDisposition {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for TrapDisposition {
    fn bitor_assign(&mut self, rhs: TrapDisposition) {
        *self = self.union(rhs);
    }
}

/// `settled`.
pub fn settled(disposition: TrapDisposition, stops: bool) -> TrapDisposition {
    if !disposition.contains(TrapDisposition::FALLS_THROUGH) {
        return disposition;
    }
    let mut disposition = disposition.without(TrapDisposition::FALLS_THROUGH) | TrapDisposition::RESUMES;
    if stops {
        disposition |= TrapDisposition::RETHROWS;
    }
    disposition
}

/// `carries_on`.
pub fn carries_on(disposition: TrapDisposition) -> bool {
    settled(disposition, false).contains(TrapDisposition::RESUMES)
}

/// `Ps1TrapSelection`.
#[derive(Clone, Debug)]
pub struct TrapSelection {
    pub members: Vec<NodeId>,
    universal: Vec<NodeId>,
    untyped: Vec<NodeId>,
    pub selectable: Vec<NodeId>,
    chosen: HashSet<NodeId>,
    pub never_selected: Vec<NodeId>,
}

fn trap_type_name(tree: &Ps1Tree, trap: NodeId) -> &str {
    match tree.kind(trap) {
        Ps1::TrapStatement { type_name, .. } => type_name,
        _ => "",
    }
}

impl TrapSelection {
    pub fn new(tree: &Ps1Tree, traps: &[NodeId]) -> TrapSelection {
        let typed_of = |t: NodeId| !pystr::strip(trap_type_name(tree, t)).is_empty();
        let typed: Vec<NodeId> = traps.iter().copied().filter(|&t| typed_of(t)).collect();
        let universal: Vec<NodeId> =
            typed.iter().copied().filter(|&t| names_every_error(trap_type_name(tree, t))).collect();
        let untyped: Vec<NodeId> = traps.iter().copied().filter(|&t| !typed_of(t)).collect();
        let mut selection = TrapSelection {
            members: traps.to_vec(),
            universal,
            untyped,
            selectable: Vec::new(),
            chosen: HashSet::new(),
            never_selected: Vec::new(),
        };
        let mut selectable = typed;
        selectable.extend(selection.catching(&HashSet::new()).into_iter().filter(|&t| !typed_of(t)));
        selection.chosen = selectable.iter().copied().collect();
        selection.never_selected = traps.iter().copied().filter(|t| !selection.chosen.contains(t)).collect();
        selection.selectable = selectable;
        selection
    }

    /// `catching(removed)`.
    pub fn catching(&self, removed: &HashSet<NodeId>) -> Vec<NodeId> {
        let universal: Vec<NodeId> = self.universal.iter().copied().filter(|t| !removed.contains(t)).collect();
        if !universal.is_empty() {
            return universal;
        }
        self.untyped.iter().copied().find(|t| !removed.contains(t)).into_iter().collect()
    }

    /// `is_selectable`.
    pub fn is_selectable(&self, trap: NodeId) -> bool {
        self.chosen.contains(&trap)
    }

    /// `takes_every_error`.
    pub fn takes_every_error(&self) -> bool {
        !self.catching(&HashSet::new()).is_empty()
    }
}
