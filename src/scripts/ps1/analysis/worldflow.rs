//! The flow-sensitive reading of the closed-world model: a port of
//! `refinery.lib.scripts.ps1.analysis.worldflow`.
//!
//! Whether the type world is closed at *one* particular read, rather than anywhere the script
//! runs: every opener is lifted into the root control-flow graph and flooded forward, and a read
//! is granted only where no flood reaches it.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::{
    reachable_forward_from_any, reachable_forward_labels, require_sources_in, CfgNode, CfgSet, ControlFlowGraph, Flow,
    LabelledReach, Projection,
};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::model::*;
use crate::scripts::ps1::patterns;

use super::aliasdef::extract_alias_definition;
use super::blocks::{classify_block, BlockReach};
use super::world::{opens_command_table_only_by_binding, ShadowSite, TypeWorld, WorldMeasurement};

/// The control-flow model of a PowerShell script (`Ps1ControlFlowModel`).
pub type Ps1ControlFlow = super::cfg::ControlFlowModel;

/// `Ps1Flood`: what one positional query of [`WorldReach`] reads.
#[derive(Clone, Debug, Default)]
pub struct Flood {
    pub poisoned: HashSet<CfgNode>,
    pub only_by: HashMap<CfgNode, Vec<NodeId>>,
    pub refuse: bool,
    pub sourced: bool,
    pub named: HashSet<String>,
}

impl Flood {
    fn sourced(sourced: bool) -> Flood {
        Flood { sourced, ..Flood::default() }
    }

    /// `Ps1Flood.spares`.
    pub fn spares(&self, tree: &Ps1Tree, node: NodeId, position: CfgNode) -> bool {
        if !self.poisoned.contains(&position) {
            return true;
        }
        match self.only_by.get(&position) {
            Some(sources) => sources.iter().all(|&source| evaluated_before(tree, node, source)),
            None => false,
        }
    }
}

/// `Ps1CommandShadows`: the forward floods from the placed redefinition sites of every command name.
pub struct CommandShadows {
    graph: Rc<ControlFlowGraph>,
    landings: IndexMap<String, Vec<CfgNode>>,
    floods: OnceCell<Option<LabelledReach<String>>>,
}

impl CommandShadows {
    /// `Ps1CommandShadows(graph, landings)`; `None` where a landing is no node of `graph`
    /// (the reference raises `ValueError`).
    pub fn new(graph: Rc<ControlFlowGraph>, landings: IndexMap<String, Vec<CfgNode>>) -> Option<CommandShadows> {
        for nodes in landings.values() {
            require_sources_in(&graph, nodes).ok()?;
        }
        Some(CommandShadows { graph, landings, floods: OnceCell::new() })
    }

    /// `Ps1CommandShadows.spares`.
    pub fn spares(&self, name: &str, position: CfgNode) -> bool {
        if !self.landings.contains_key(name) {
            return false;
        }
        let floods = self.floods.get_or_init(|| {
            let sources: Vec<(String, Vec<CfgNode>)> = self.landings.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            reachable_forward_labels(&self.graph, &sources).ok()
        });
        match floods {
            Some(floods) => !floods.reaches(&name.to_string(), position),
            None => false,
        }
    }
}

/// The version a cache answers for (`read_version`).
pub type ReadVersion = Rc<dyn Fn(&Ps1Tree) -> u64>;

/// `Ps1WorldReach`: the world as the purity gate reads it at a position.
pub struct WorldReach {
    world: TypeWorld,
    root: Option<NodeId>,
    control_flow: Option<Rc<Ps1ControlFlow>>,
    type_flood: Flood,
    trust_flood: Flood,
    command_flood: Flood,
    table_flood: Flood,
    shadow_poisoned: Option<CommandShadows>,
    refuse: bool,
    build_version: u64,
    read_version: Option<ReadVersion>,
}

/// The keyword arguments of `Ps1WorldReach(world, ...)`.
#[derive(Default)]
struct ReachParts {
    control_flow: Option<Rc<Ps1ControlFlow>>,
    type_flood: Option<Flood>,
    trust_flood: Option<Flood>,
    command_flood: Option<Flood>,
    table_flood: Option<Flood>,
    shadow_poisoned: Option<CommandShadows>,
    refuse: bool,
}

impl WorldReach {
    /// `Ps1WorldReach(world)`: a reach model built without flow context, which answers each
    /// positional query with the whole-run verdict.
    pub fn new(world: TypeWorld) -> WorldReach {
        WorldReach::assemble(world, None, 0, None, ReachParts::default())
    }

    fn assemble(
        world: TypeWorld,
        root: Option<NodeId>,
        build_version: u64,
        read_version: Option<ReadVersion>,
        parts: ReachParts,
    ) -> WorldReach {
        let table_default = Flood::sourced(!world.command_table_closed());
        WorldReach {
            root,
            control_flow: parts.control_flow,
            type_flood: parts.type_flood.unwrap_or_default(),
            trust_flood: parts.trust_flood.unwrap_or_default(),
            command_flood: parts.command_flood.unwrap_or_default(),
            table_flood: parts.table_flood.unwrap_or(table_default),
            shadow_poisoned: parts.shadow_poisoned,
            refuse: parts.refuse,
            build_version,
            read_version,
            world,
        }
    }

    /// The leaf world this reads.
    pub fn world(&self) -> &TypeWorld {
        &self.world
    }

    /// `_stale`.
    fn stale(&self, tree: &Ps1Tree) -> bool {
        let Some(root) = self.root else { return false };
        let version = match &self.read_version {
            None => tree.tree_version(root),
            Some(read) => read(tree),
        };
        version != self.build_version
    }

    /// `closed_for_the_whole_run`.
    pub fn closed_for_the_whole_run(&self, tree: &Ps1Tree) -> bool {
        !self.stale(tree) && self.world.closed_for_the_whole_run()
    }

    /// `shadowed_names`.
    pub fn shadowed_names(&self) -> &HashSet<String> {
        self.world.shadowed_names()
    }

    /// `may_trust_command_name_at`.
    pub fn may_trust_command_name_at(&self, tree: &Ps1Tree, name: &str, node: NodeId) -> bool {
        if self.stale(tree) {
            return false;
        }
        if self.world.may_trust_command_name(name) {
            return true;
        }
        if self.trust_flood.refuse {
            return false;
        }
        match self.position_in_root(tree, node) {
            Some(position) => self.trusted_at(tree, name, position, Some(node)),
            None => false,
        }
    }

    /// `may_trust_invocation`.
    pub fn may_trust_invocation(&self, tree: &Ps1Tree, invocation: NodeId) -> bool {
        if self.stale(tree) {
            return false;
        }
        let written = ast::get_command_name(tree, invocation);
        let resolved = ast::resolve_command_name(tree, invocation);
        let (Some(written), Some(resolved)) = (written, resolved) else { return false };
        let names = [written, resolved];
        if names.iter().all(|name| self.world.runs_the_command_it_names(name)) {
            return true;
        }
        if self.command_flood.refuse {
            return false;
        }
        let Some(position) = self.position_in_root(tree, invocation) else { return false };
        names.iter().all(|name| {
            self.world.runs_the_command_it_names(name)
                || self.unshadowed_where_spared(tree, name, position, Some(invocation), &self.command_flood)
        })
    }

    /// `_climb_is_trusted`.
    fn climb_is_trusted(&self, tree: &Ps1Tree, climbed: &[String], position: CfgNode) -> bool {
        climbed.iter().all(|name| self.trusted_at(tree, name, position, None))
    }

    /// `_trusted_at`.
    fn trusted_at(&self, tree: &Ps1Tree, name: &str, position: CfgNode, node: Option<NodeId>) -> bool {
        if self.world.may_trust_command_name(name) {
            return true;
        }
        self.unshadowed_where_spared(tree, name, position, node, &self.trust_flood)
    }

    /// `_unshadowed_where_spared`.
    fn unshadowed_where_spared(&self, tree: &Ps1Tree, name: &str, position: CfgNode, node: Option<NodeId>, flood: &Flood) -> bool {
        match node {
            None => {
                if flood.poisoned.contains(&position) {
                    return false;
                }
            }
            Some(node) => {
                if !flood.spares(tree, node, position) {
                    return false;
                }
            }
        }
        if !self.world.command_shadowed(name) {
            return true;
        }
        match &self.shadow_poisoned {
            Some(shadows) => shadows.spares(&ast::normalize_command_name(name), position),
            None => false,
        }
    }

    /// `closed_at`.
    pub fn closed_at(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        if self.stale(tree) {
            return false;
        }
        if self.closed_for_the_whole_run(tree) {
            return true;
        }
        if self.type_flood.refuse {
            return false;
        }
        match self.position_in_root(tree, node) {
            Some(position) => self.type_flood.spares(tree, node, position),
            None => false,
        }
    }

    /// `may_read_the_command_table_at`.
    pub fn may_read_the_command_table_at<S: AsRef<str>>(&self, tree: &Ps1Tree, node: NodeId, patterns: &[S]) -> bool {
        if self.stale(tree) {
            return false;
        }
        if !self.table_flood.sourced && self.world.shadowed_names().is_empty() {
            return true;
        }
        if self.table_flood.refuse {
            return false;
        }
        let Some(position) = self.position_in_root(tree, node) else { return false };
        if !self.table_flood.spares(tree, node, position) {
            return false;
        }
        let regexes: Vec<_> = patterns.iter().map(|pattern| patterns::wildcard_regex(pattern.as_ref(), false)).collect();
        let names: IndexSet<&String> = self.world.shadowed_names().iter().chain(self.table_flood.named.iter()).collect();
        for name in names {
            if !regexes.iter().any(|regex| regex.as_ref().map_or(true, |regex| regex.is_match(name))) {
                continue;
            }
            match &self.shadow_poisoned {
                Some(shadows) if shadows.spares(name, position) => {}
                _ => return false,
            }
        }
        true
    }

    /// `_position_in_root`.
    fn position_in_root(&self, tree: &Ps1Tree, node: NodeId) -> Option<CfgNode> {
        if self.refuse {
            return None;
        }
        let control_flow = self.control_flow.as_ref()?;
        let root = self.root?;
        let mut climbed: Vec<String> = Vec::new();
        let mut node = node;
        loop {
            let (graph, position) = Flow::locate(&**control_flow, tree, node)?;
            if graph.owner == root {
                return if self.climb_is_trusted(tree, &climbed, position) { Some(position) } else { None };
            }
            let site = runs_in_place(tree, graph.owner)?;
            let site_name = match tree.kind(site) {
                Ps1::CommandInvocation { name, .. } => *name,
                _ => None,
            };
            if site_name != Some(graph.owner) {
                climbed.push(ast::resolve_command_name(tree, site)?);
            }
            node = site;
        }
    }
}

/// `_runs_in_place`.
fn runs_in_place(tree: &Ps1Tree, owner: NodeId) -> Option<NodeId> {
    if !matches!(tree.kind(owner), Ps1::ScriptBlock { .. }) {
        return None;
    }
    let facts = classify_block(tree, owner);
    if facts.reach != BlockReach::Immediate {
        return None;
    }
    let site = facts.site?;
    if matches!(tree.kind(site), Ps1::CommandInvocation { .. }) {
        Some(site)
    } else {
        None
    }
}

/// `build_world_reach`. `control_flow_of` is called only where a position has to be read, and is
/// handed the tree so that it may build the graphs (`lambda: self.control_flow`).
pub fn build_world_reach(
    tree: &mut Ps1Tree,
    measurement: &WorldMeasurement,
    control_flow_of: &mut dyn FnMut(&mut Ps1Tree) -> Rc<Ps1ControlFlow>,
    read_version: Option<ReadVersion>,
) -> WorldReach {
    let world = measurement.world.clone();
    let root = measurement.root;
    let version = measurement.build_version;
    let reach = |parts: ReachParts| WorldReach::assemble(world.clone(), Some(root), version, read_version.clone(), parts);
    let table_sourced = !measurement.command_openers.is_empty() || !measurement.table_writers.is_empty();
    let unordered = || ReachParts { table_flood: Some(Flood::sourced(table_sourced)), refuse: true, ..ReachParts::default() };
    if tree.tree_version(root) != version {
        return reach(unordered());
    }
    if world.closed_for_the_whole_run() && measurement.shadow_sites.is_empty() && !table_sourced {
        return reach(ReachParts::default());
    }
    let process_block = match tree.kind(root) {
        Ps1::Script { process_block, .. } => *process_block,
        _ => None,
    };
    if process_block.is_some() || names_own_path(tree, root) {
        return reach(unordered());
    }
    let control_flow = control_flow_of(tree);
    let tree: &Ps1Tree = tree;
    let Some(root_graph) = Flow::graph_of(&*control_flow, root) else { return reach(unordered()) };
    let mut type_refuse = false;
    let mut command_refuse = false;
    let mut table_refuse = false;
    let opens_type: HashSet<NodeId> = measurement.type_openers.iter().copied().collect();
    let opens_command: HashSet<NodeId> = measurement.command_openers.iter().copied().collect();
    let mut sources = Placed::default();
    let mut command_sources = Placed::default();
    let mut table_sources = Placed::default();
    let mut binding_sites: Vec<ShadowSite> = Vec::new();

    let place = |node: NodeId, landing: CfgNode, placed: &mut Placed| {
        let direct = Flow::locate(&*control_flow, tree, node).is_some_and(|(_, located)| located == landing);
        placed.sources.push(landing);
        placed.standing.entry(landing).or_default().push(if direct { Some(node) } else { None });
    };

    for &opener in &measurement.openers {
        if matches!(tree.kind(opener), Ps1::ClassDefinition { .. } | Ps1::EnumDefinition { .. }) {
            type_refuse = true;
            continue;
        }
        let bound = opens_command_table_only_by_binding(tree, opener);
        let skipped = bound.is_some_and(|bound| !measurement.invoked_command_names.contains(&bound));
        let Some(landing) = lift_to_root(tree, &control_flow, opener, &root_graph) else {
            if opens_type.contains(&opener) {
                type_refuse = true;
            }
            if opens_command.contains(&opener) {
                command_refuse = true;
                table_refuse = true;
            }
            continue;
        };
        if !skipped {
            place(opener, landing, &mut sources);
        }
        if !opens_command.contains(&opener) {
            continue;
        }
        if !skipped {
            place(opener, landing, &mut command_sources);
        }
        let listed = names_a_binding_lists(tree, opener);
        if !listed.is_empty() {
            binding_sites.extend(listed.into_iter().map(|name| ShadowSite { name, site: opener }));
        } else {
            place(opener, landing, &mut table_sources);
        }
    }
    for &writer in &measurement.table_writers {
        let Some(landing) = lift_to_root(tree, &control_flow, writer, &root_graph) else {
            table_refuse = true;
            continue;
        };
        place(writer, landing, &mut table_sources);
    }
    let (poisoned, only_by) = flood_positions(&root_graph, &sources);
    let (command_poisoned, command_only_by) = flood_positions(&root_graph, &command_sources);
    let (table_poisoned, table_only_by) = flood_positions(&root_graph, &table_sources);
    let named: HashSet<String> = binding_sites.iter().map(|site| site.name.clone()).collect();
    let sites: Vec<ShadowSite> = measurement.shadow_sites.iter().cloned().chain(binding_sites).collect();
    let shadow_poisoned = flood_shadow_sites(tree, &sites, &control_flow, &root_graph);
    let sourced = !sources.sources.is_empty();
    let parts = ReachParts {
        type_flood: Some(Flood {
            poisoned: poisoned.clone(),
            only_by: only_by.clone(),
            refuse: type_refuse,
            sourced,
            named: HashSet::new(),
        }),
        trust_flood: Some(Flood { poisoned, only_by, refuse: command_refuse, sourced, named: HashSet::new() }),
        command_flood: Some(Flood {
            poisoned: command_poisoned,
            only_by: command_only_by,
            refuse: command_refuse,
            sourced: !command_sources.sources.is_empty(),
            named: HashSet::new(),
        }),
        table_flood: Some(Flood {
            poisoned: table_poisoned,
            only_by: table_only_by,
            refuse: table_refuse,
            sourced: table_sourced,
            named,
        }),
        shadow_poisoned,
        control_flow: Some(control_flow.clone()),
        refuse: false,
    };
    reach(parts)
}

/// The sources of one flood and the openers standing on each (`sources`, `standing`).
#[derive(Default)]
struct Placed {
    sources: Vec<CfgNode>,
    standing: HashMap<CfgNode, Vec<Option<NodeId>>>,
}

/// `_names_a_binding_lists`.
fn names_a_binding_lists(tree: &Ps1Tree, opener: NodeId) -> Vec<String> {
    if opens_command_table_only_by_binding(tree, opener).is_none() || !matches!(tree.kind(opener), Ps1::CommandInvocation { .. }) {
        return Vec::new();
    }
    let Some(alias) = extract_alias_definition(tree, opener) else { return Vec::new() };
    let mut names: IndexSet<String> = IndexSet::new();
    names.insert(ast::normalize_command_name(&alias.name));
    names.insert(ast::resolve_command_spelling(&alias.name));
    names.into_iter().collect()
}

/// `_flood_positions`.
fn flood_positions(root_graph: &ControlFlowGraph, placed: &Placed) -> (HashSet<CfgNode>, HashMap<CfgNode, Vec<NodeId>>) {
    let successors: Vec<CfgNode> =
        placed.sources.iter().flat_map(|&source| Projection::Forward.successors(root_graph, source)).collect();
    let after: CfgSet = reachable_forward_from_any(root_graph, successors).unwrap_or_default();
    let mut poisoned_only_by: HashMap<CfgNode, Vec<NodeId>> = HashMap::new();
    for &source in &placed.sources {
        let openers = &placed.standing[&source];
        if after.contains(&source) || root_graph.is_hub_bound(source) || openers.contains(&None) {
            continue;
        }
        poisoned_only_by.insert(source, openers.iter().flatten().copied().collect());
    }
    let poisoned = reachable_forward_from_any(root_graph, placed.sources.iter().copied()).unwrap_or_default();
    (poisoned.into_iter().collect(), poisoned_only_by)
}

/// `_evaluated_before`.
fn evaluated_before(tree: &Ps1Tree, node: NodeId, opener: NodeId) -> bool {
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if c == opener {
            return true;
        }
        if matches!(tree.kind(c), Ps1::ScriptBlock { .. }) {
            return false;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `_flood_shadow_sites`.
fn flood_shadow_sites(
    tree: &Ps1Tree,
    sites: &[ShadowSite],
    control_flow: &Ps1ControlFlow,
    root_graph: &Rc<ControlFlowGraph>,
) -> Option<CommandShadows> {
    let mut landings: IndexMap<String, Vec<CfgNode>> = IndexMap::new();
    let mut unplaceable: HashSet<String> = HashSet::new();
    for site in sites {
        if unplaceable.contains(&site.name) {
            continue;
        }
        let Some(landing) = lift_to_root(tree, control_flow, site.site, root_graph) else {
            unplaceable.insert(site.name.clone());
            landings.shift_remove(&site.name);
            continue;
        };
        landings.entry(site.name.clone()).or_default().push(landing);
    }
    CommandShadows::new(root_graph.clone(), landings)
}

/// `_lift_to_root`.
fn lift_to_root(tree: &Ps1Tree, control_flow: &Ps1ControlFlow, opener: NodeId, root_graph: &ControlFlowGraph) -> Option<CfgNode> {
    let mut node = opener;
    loop {
        let (graph, cfg_node) = Flow::locate(&*control_flow, tree, node)?;
        if graph.serial() == root_graph.serial() {
            return Some(cfg_node);
        }
        node = graph.owner;
    }
}

/// `_SELF_PATH_NAMES`.
const SELF_PATH_NAMES: [&str; 5] = ["pscommandpath", "myinvocation", "psscriptroot", "pscallstack", "getcommandlineargs"];

/// `_names_own_path`.
fn names_own_path(tree: &Ps1Tree, root: NodeId) -> bool {
    for node in tree.walk(root) {
        match tree.kind(node) {
            Ps1::Variable { name, .. } => {
                if SELF_PATH_NAMES.contains(&pystr::lower(name).as_str()) {
                    return true;
                }
            }
            Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => {
                let value = pystr::lower(value);
                if SELF_PATH_NAMES.iter().any(|name| value.contains(name)) {
                    return true;
                }
            }
            Ps1::MemberAccess { member: None, member_name, .. } | Ps1::InvokeMember { member: None, member_name, .. } => {
                if SELF_PATH_NAMES.contains(&pystr::lower(member_name).as_str()) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}
