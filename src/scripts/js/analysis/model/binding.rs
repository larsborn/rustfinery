//! The enums, `Binding`, `AnnexBCopy`, `FunctionNames` and `Scope` of
//! `refinery.lib.scripts.js.analysis.model` (lines 291-781), and the arena that holds them.
//!
//! Python compares bindings, scopes and copies by identity and they point at each other in cycles;
//! here each lives in the [`Arena`] of its model and is named by a `Copy` index ([`BindingId`],
//! [`ScopeId`], [`CopyId`]). Nothing is ever removed from an arena: a binding an update drops is
//! merely no longer reachable from a scope, like a node removed from the tree.

use std::collections::HashSet;
use std::ops::{Index, IndexMut};

use indexmap::IndexMap;

use super::free::{copy_received_by, governing_target, is_global_alias_access, loop_head_assigns};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::changes::ModelTypes;
use crate::scripts::js::analysis::reads::{self, ReadKind, Subject};
use crate::scripts::js::model::{Js, JsTree};

/// The index of a [`Scope`] in the [`Arena`] of its model.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct ScopeId(pub u32);

/// The index of a [`Binding`] in the [`Arena`] of its model.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct BindingId(pub u32);

/// The index of an [`AnnexBCopy`] in the [`Arena`] of its model.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct CopyId(pub u32);

/// `ScopeKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ScopeKind {
    Script,
    Function,
    /// The own name of a named function expression.
    Name,
    /// A parameter list holding an expression.
    Params,
    Block,
    Catch,
    Class,
    With,
    StaticBlock,
    Field,
}

impl ScopeKind {
    pub fn value(self) -> &'static str {
        match self {
            ScopeKind::Script => "script",
            ScopeKind::Function => "function",
            ScopeKind::Name => "name",
            ScopeKind::Params => "params",
            ScopeKind::Block => "block",
            ScopeKind::Catch => "catch",
            ScopeKind::Class => "class",
            ScopeKind::With => "with",
            ScopeKind::StaticBlock => "static-block",
            ScopeKind::Field => "field",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ScopeKind::Script => "SCRIPT",
            ScopeKind::Function => "FUNCTION",
            ScopeKind::Name => "NAME",
            ScopeKind::Params => "PARAMS",
            ScopeKind::Block => "BLOCK",
            ScopeKind::Catch => "CATCH",
            ScopeKind::Class => "CLASS",
            ScopeKind::With => "WITH",
            ScopeKind::StaticBlock => "STATIC_BLOCK",
            ScopeKind::Field => "FIELD",
        }
    }
}

/// `BindingKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BindingKind {
    Var,
    Let,
    Const,
    Param,
    Function,
    Class,
    Catch,
    Import,
    Arguments,
    /// The own name of a named function expression.
    FuncName,
    /// A name assigned but never declared.
    ImplicitGlobal,
}

impl BindingKind {
    pub fn value(self) -> &'static str {
        match self {
            BindingKind::Var => "var",
            BindingKind::Let => "let",
            BindingKind::Const => "const",
            BindingKind::Param => "param",
            BindingKind::Function => "function",
            BindingKind::Class => "class",
            BindingKind::Catch => "catch",
            BindingKind::Import => "import",
            BindingKind::Arguments => "arguments",
            BindingKind::FuncName => "func_name",
            BindingKind::ImplicitGlobal => "implicit_global",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            BindingKind::Var => "VAR",
            BindingKind::Let => "LET",
            BindingKind::Const => "CONST",
            BindingKind::Param => "PARAM",
            BindingKind::Function => "FUNCTION",
            BindingKind::Class => "CLASS",
            BindingKind::Catch => "CATCH",
            BindingKind::Import => "IMPORT",
            BindingKind::Arguments => "ARGUMENTS",
            BindingKind::FuncName => "FUNC_NAME",
            BindingKind::ImplicitGlobal => "IMPLICIT_GLOBAL",
        }
    }
}

/// `Role`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Role {
    Read,
    Write,
    Readwrite,
}

impl Role {
    pub fn value(self) -> &'static str {
        match self {
            Role::Read => "read",
            Role::Write => "write",
            Role::Readwrite => "readwrite",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Role::Read => "READ",
            Role::Write => "WRITE",
            Role::Readwrite => "READWRITE",
        }
    }
}

/// `ContainerRole`: how a reference touches the container value its binding holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ContainerRole {
    MemberRead,
    MemberWrite,
    MemberCall,
    Rebind,
    VerdictRead,
    Escape,
}

impl ContainerRole {
    pub fn value(self) -> &'static str {
        match self {
            ContainerRole::MemberRead => "member_read",
            ContainerRole::MemberWrite => "member_write",
            ContainerRole::MemberCall => "member_call",
            ContainerRole::Rebind => "rebind",
            ContainerRole::VerdictRead => "verdict_read",
            ContainerRole::Escape => "escape",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ContainerRole::MemberRead => "MEMBER_READ",
            ContainerRole::MemberWrite => "MEMBER_WRITE",
            ContainerRole::MemberCall => "MEMBER_CALL",
            ContainerRole::Rebind => "REBIND",
            ContainerRole::VerdictRead => "VERDICT_READ",
            ContainerRole::Escape => "ESCAPE",
        }
    }
}

/// The handles of the JavaScript semantic model as `analysis.changes` and `analysis.reads` name
/// them (`ModelTypes`): a binding is a [`BindingId`], a scope a [`ScopeId`].
///
/// `binding.scope.node` cannot be answered from a `BindingId` alone (a scope's node changes where
/// an update resets the scope in place, `pieces._reset`), so `reads::covers` / `reads::uncovered`
/// take it as a closure over the arena (W3a): `&|b| model.arena[model.arena[*b].scope].node`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct JsModel;

impl ModelTypes for JsModel {
    type Binding = BindingId;
    type Scope = ScopeId;
}

/// Notes the read of a read path whose subject is a binding (`read_path(kind, subject=...)`).
pub(crate) fn noted(kind: ReadKind, binding: BindingId) {
    let _ = reads::enter_read_path::<JsModel>(kind, Some(Subject::Binding(binding)), &[]);
}

/// Notes the read of a read path whose subject is a node.
pub(crate) fn noted_node(kind: ReadKind, node: NodeId) {
    let _ = reads::enter_read_path::<JsModel>(kind, Some(Subject::Node(node)), &[]);
}

/// `Binding`: a single declared name within one scope. Every `ReferenceNode` is a `NodeId`
/// (an identifier, a member access, a `this`, or a function declaration standing in for the read
/// an Annex B copy makes). The tuples of the reference are `Vec`s, replaced whole where Python
/// assigns a new tuple; `stored_elsewhere` is the `frozenset` of declaring identifiers.
#[derive(Clone, Debug)]
pub struct Binding {
    /// The index of the binding in its arena (identity).
    pub id: BindingId,
    pub name: String,
    pub kind: BindingKind,
    pub scope: ScopeId,
    pub declarations: Vec<NodeId>,
    pub reads: Vec<NodeId>,
    pub writes: Vec<NodeId>,
    pub dynamic_refs: Vec<NodeId>,
    pub indefinite_writes: Vec<NodeId>,
    pub captured: bool,
    pub written_at_entry: bool,
    pub reachable_through_a_handed_object: bool,
    pub referenced_through_an_alias: bool,
    pub exported: bool,
    pub copies_made: Vec<CopyId>,
    pub copies_received: Vec<CopyId>,
    pub supplied_by_host: bool,
    pub may_be_absent: bool,
    pub stored_elsewhere: HashSet<NodeId>,
}

impl Binding {
    /// A binding with the defaults of the dataclass.
    pub fn new(id: BindingId, name: impl Into<String>, kind: BindingKind, scope: ScopeId) -> Binding {
        Binding {
            id,
            name: name.into(),
            kind,
            scope,
            declarations: Vec::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            dynamic_refs: Vec::new(),
            indefinite_writes: Vec::new(),
            captured: false,
            written_at_entry: false,
            reachable_through_a_handed_object: false,
            referenced_through_an_alias: false,
            exported: false,
            copies_made: Vec::new(),
            copies_received: Vec::new(),
            supplied_by_host: false,
            may_be_absent: false,
            stored_elsewhere: HashSet::new(),
        }
    }

    /// `captured_from`: whether a reference standing in `scope` reaches the binding from another
    /// closure home than the binding's, or from no scope at all.
    pub fn captured_from(&self, arena: &Arena, scope: Option<ScopeId>) -> bool {
        match scope {
            None => true,
            Some(scope) => arena.closure_home(scope) != arena.closure_home(self.scope),
        }
    }

    /// `declared_within`: whether the scope declaring the binding is introduced by `node` or by a
    /// node inside it.
    pub fn declared_within(&self, tree: &JsTree, arena: &Arena, node: NodeId) -> bool {
        let owner = arena[self.scope].node;
        owner == node || tree.is_descendant_of(owner, node)
    }

    /// `declared_among`: whether the scope declaring the binding is introduced by one of `nodes`.
    pub fn declared_among(&self, arena: &Arena, nodes: &HashSet<NodeId>) -> bool {
        nodes.contains(&arena[self.scope].node)
    }

    /// `is_read` (a read path of `ReadKind.RESOLUTION`).
    pub fn is_read(&self) -> bool {
        noted(ReadKind::Resolution, self.id);
        !self.reads.is_empty()
    }

    /// `is_implicit_global`.
    pub fn is_implicit_global(&self) -> bool {
        noted(ReadKind::Resolution, self.id);
        self.kind == BindingKind::ImplicitGlobal
    }

    /// `declared_kind`.
    pub fn declared_kind(&self) -> BindingKind {
        noted(ReadKind::Resolution, self.id);
        self.kind
    }

    /// `seen_without_a_spelling`.
    pub fn seen_without_a_spelling(&self) -> bool {
        noted(ReadKind::Resolution, self.id);
        self.exported || self.reachable_through_a_handed_object || self.referenced_through_an_alias
    }

    /// `is_hoisted`.
    pub fn is_hoisted(&self) -> bool {
        matches!(self.kind, BindingKind::Var | BindingKind::Function)
    }

    /// `is_lexical`.
    pub fn is_lexical(&self) -> bool {
        matches!(self.kind, BindingKind::Let | BindingKind::Const | BindingKind::Class)
    }

    /// `is_dead`.
    pub fn is_dead(&self) -> bool {
        noted(ReadKind::Resolution, self.id);
        // `self.is_read` is a read path of the same subject and kind, noted above.
        self.reads.is_empty() && self.dynamic_refs.is_empty() && !self.exported
    }

    /// `has_indefinite_write` (a read path of `ReadKind.VALUES`).
    pub fn has_indefinite_write(&self) -> bool {
        noted(ReadKind::Values, self.id);
        !self.indefinite_writes.is_empty() || self.written_at_entry
    }

    /// `has_global_member_write`.
    pub fn has_global_member_write(&self, tree: &JsTree) -> bool {
        self.writes.iter().any(|w| is_global_alias_access(tree, *w))
    }

    /// `has_member_reference`.
    pub fn has_member_reference(&self, tree: &JsTree) -> bool {
        self.reads.iter().chain(self.writes.iter()).any(|r| is_global_alias_access(tree, *r))
    }

    /// `store_sites` (a read path of `ReadKind.VALUES`).
    pub fn store_sites(&self, tree: &JsTree, arena: &Arena) -> Vec<NodeId> {
        noted(ReadKind::Values, self.id);
        let mut sites = self.writes.clone();
        for &declaration in &self.declarations {
            if where_it_stores(tree, arena, self, declaration) != DeclarationStore::WhereItRuns {
                continue;
            }
            match tree.parent(declaration) {
                Some(function) if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) => sites.push(function),
                _ => sites.push(declaration),
            }
        }
        sites
    }
}

/// `_DeclarationStore`: where a declaration stores into the binding it declares.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum DeclarationStore {
    WhereItRuns,
    Nowhere,
    OnEntry,
}

/// `_where_it_stores`: where `declaration`, one of the declarations of `binding`, stores into it.
pub fn where_it_stores(tree: &JsTree, arena: &Arena, binding: &Binding, declaration: NodeId) -> DeclarationStore {
    if binding.is_lexical() {
        return DeclarationStore::WhereItRuns;
    }
    let parent = tree.parent(declaration);
    if binding.stored_elsewhere.contains(&declaration) {
        return DeclarationStore::Nowhere;
    }
    if let Some(p) = parent {
        if let Js::FunctionDeclaration { id, .. } = tree.kind(p) {
            if *id == Some(declaration) {
                if copy_received_by(arena, binding, Some(p)).is_none() {
                    return DeclarationStore::OnEntry;
                }
                return DeclarationStore::WhereItRuns;
            }
        }
    }
    let (governor, operand) = governing_target(tree, declaration);
    if let Some(g) = governor {
        if let Js::VariableDeclarator { id, init } = tree.kind(g) {
            if *id == Some(operand) {
                if init.is_some() || loop_head_assigns(tree, g) {
                    return DeclarationStore::WhereItRuns;
                }
                return DeclarationStore::Nowhere;
            }
        }
    }
    DeclarationStore::OnEntry
}

/// `AnnexBCopy`: the copy Annex B makes of a function declared in a block outside strict code.
#[derive(Clone, Debug)]
pub struct AnnexBCopy {
    /// The index of the copy in its arena (identity).
    pub id: CopyId,
    pub declaration: NodeId,
    pub block: BindingId,
    pub var: BindingId,
    pub conditional: bool,
}

impl AnnexBCopy {
    /// `observed`: whether anything may read what the copy stores.
    pub fn observed(&self, arena: &Arena) -> bool {
        let var = &arena[self.var];
        super::free::referenced(var) || super::free::reached(var)
    }
}

/// `FunctionNames`: the names a function is called and observed through.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct FunctionNames {
    pub own: BindingId,
    pub copy: Option<CopyId>,
}

impl FunctionNames {
    /// `bindings`: every name of the function, its own first.
    pub fn bindings(&self, arena: &Arena) -> Vec<BindingId> {
        match self.copy {
            None => vec![self.own],
            Some(copy) => vec![self.own, arena[copy].var],
        }
    }

    /// `reads_of`.
    pub fn reads_of(&self, arena: &Arena, binding: BindingId) -> Vec<NodeId> {
        if let Some(copy) = self.copy {
            let copy = &arena[copy];
            if binding == copy.block {
                return arena[binding].reads.iter().copied().filter(|r| *r != copy.declaration).collect();
            }
        }
        arena[binding].reads.clone()
    }

    /// `references_of`.
    pub fn references_of(&self, arena: &Arena, binding: BindingId) -> Vec<NodeId> {
        let mut out = self.reads_of(arena, binding);
        out.extend(arena[binding].writes.iter().copied());
        out
    }

    /// `reads`.
    pub fn reads(&self, arena: &Arena) -> Vec<NodeId> {
        self.bindings(arena).into_iter().flat_map(|b| self.reads_of(arena, b)).collect()
    }
}

/// `Scope`: a lexical scope. `bindings` keeps the insertion order of the reference's mapping.
#[derive(Clone, Debug)]
pub struct Scope {
    /// The index of the scope in its arena (identity).
    pub id: ScopeId,
    pub kind: ScopeKind,
    pub node: NodeId,
    pub parent: Option<ScopeId>,
    pub children: Vec<ScopeId>,
    pub bindings: IndexMap<String, BindingId>,
    pub is_dynamic: bool,
    pub function_body: Option<ScopeId>,
}

impl Scope {
    /// A scope with the defaults of the dataclass.
    pub fn new(id: ScopeId, kind: ScopeKind, node: NodeId, parent: Option<ScopeId>) -> Scope {
        Scope { id, kind, node, parent, children: Vec::new(), bindings: IndexMap::new(), is_dynamic: false, function_body: None }
    }

    /// `is_var_scope`.
    pub fn is_var_scope(&self) -> bool {
        matches!(self.kind, ScopeKind::Function | ScopeKind::Script | ScopeKind::StaticBlock | ScopeKind::Params)
    }
}

/// The scopes, bindings and Annex B copies of one model.
#[derive(Clone, Debug, Default)]
pub struct Arena {
    pub scopes: Vec<Scope>,
    pub bindings: Vec<Binding>,
    pub copies: Vec<AnnexBCopy>,
}

impl Index<ScopeId> for Arena {
    type Output = Scope;
    fn index(&self, id: ScopeId) -> &Scope {
        &self.scopes[id.0 as usize]
    }
}

impl IndexMut<ScopeId> for Arena {
    fn index_mut(&mut self, id: ScopeId) -> &mut Scope {
        &mut self.scopes[id.0 as usize]
    }
}

impl Index<BindingId> for Arena {
    type Output = Binding;
    fn index(&self, id: BindingId) -> &Binding {
        &self.bindings[id.0 as usize]
    }
}

impl IndexMut<BindingId> for Arena {
    fn index_mut(&mut self, id: BindingId) -> &mut Binding {
        &mut self.bindings[id.0 as usize]
    }
}

impl Index<CopyId> for Arena {
    type Output = AnnexBCopy;
    fn index(&self, id: CopyId) -> &AnnexBCopy {
        &self.copies[id.0 as usize]
    }
}

impl IndexMut<CopyId> for Arena {
    fn index_mut(&mut self, id: CopyId) -> &mut AnnexBCopy {
        &mut self.copies[id.0 as usize]
    }
}

impl Arena {
    /// `Scope(kind, node, parent)`: a new scope, not yet among the children of its parent.
    pub fn new_scope(&mut self, kind: ScopeKind, node: NodeId, parent: Option<ScopeId>) -> ScopeId {
        let id = ScopeId(self.scopes.len() as u32);
        self.scopes.push(Scope::new(id, kind, node, parent));
        id
    }

    /// `Binding(name, kind, scope)`: a new binding, not yet in the mapping of its scope.
    pub fn new_binding(&mut self, name: impl Into<String>, kind: BindingKind, scope: ScopeId) -> BindingId {
        let id = BindingId(self.bindings.len() as u32);
        self.bindings.push(Binding::new(id, name, kind, scope));
        id
    }

    /// `AnnexBCopy(declaration, block, var, conditional)`.
    pub fn new_copy(&mut self, declaration: NodeId, block: BindingId, var: BindingId, conditional: bool) -> CopyId {
        let id = CopyId(self.copies.len() as u32);
        self.copies.push(AnnexBCopy { id, declaration, block, var, conditional });
        id
    }

    /// `Scope.var_scope`.
    pub fn var_scope(&self, scope: ScopeId) -> Option<ScopeId> {
        let mut cursor = Some(scope);
        while let Some(s) = cursor {
            if self[s].is_var_scope() {
                return Some(s);
            }
            cursor = self[s].parent;
        }
        None
    }

    /// `Scope.closure_home`.
    pub fn closure_home(&self, scope: ScopeId) -> Option<ScopeId> {
        if let Some(body) = self[scope].function_body {
            return Some(body);
        }
        let mut home = Some(scope);
        while let Some(h) = home {
            let s = &self[h];
            if s.is_var_scope() || s.kind == ScopeKind::Field {
                break;
            }
            home = s.parent;
        }
        if let Some(h) = home {
            if let Some(body) = self[h].function_body {
                return Some(body);
            }
        }
        home
    }

    /// `Scope.contains`: whether `scope` lexically contains `other`; with `strict`, a scope
    /// nested strictly below it only.
    pub fn contains(&self, scope: ScopeId, other: ScopeId, strict: bool) -> bool {
        let mut cursor = if strict { self[other].parent } else { Some(other) };
        while let Some(c) = cursor {
            if c == scope {
                return true;
            }
            cursor = self[c].parent;
        }
        false
    }

    /// `Scope.introduced_within`.
    pub fn introduced_within(&self, scope: ScopeId, function: NodeId) -> bool {
        let mut cursor = Some(scope);
        while let Some(c) = cursor {
            if self[c].node == function {
                return true;
            }
            cursor = self[c].parent;
        }
        false
    }

    /// `crosses_dynamic_scope`.
    pub fn crosses_dynamic_scope(&self, scope: Option<ScopeId>) -> bool {
        let mut cursor = scope;
        while let Some(c) = cursor {
            if self[c].is_dynamic {
                return true;
            }
            cursor = self[c].parent;
        }
        false
    }
}

/// `crosses_dynamic_scope`.
pub fn crosses_dynamic_scope(arena: &Arena, scope: Option<ScopeId>) -> bool {
    arena.crosses_dynamic_scope(scope)
}
