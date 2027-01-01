//! Tests of the tree with a toy language that has every shape of child field.

use super::units::{covering_unit, reached_units, UnitRule, UnitTree};
use super::*;

#[derive(Clone, Debug)]
pub struct Clause {
    condition: Option<NodeId>,
    block: Option<NodeId>,
}

impl TupleItem for Clause {
    fn slots(&self, out: &mut Vec<Option<NodeId>>) {
        out.push(self.condition);
        out.push(self.block);
    }

    fn slots_mut(&mut self, f: &mut dyn FnMut(&mut Option<NodeId>)) {
        f(&mut self.condition);
        f(&mut self.block);
    }
}

crate::script_nodes! {
    pub enum Toy {
        Program = "ToyProgram" (program) { #[child] body: Vec<NodeId> },
        Block = "ToyBlock" { #[child] body: Vec<NodeId> },
        Name = "ToyName" { name: String },
        Binary = "ToyBinary" { #[child] left: Option<NodeId>, operator: String, #[child] right: Option<NodeId> },
        Call = "ToyCall" { #[child] callee: Option<NodeId>, #[child] arguments: Vec<Option<NodeId>> },
        If = "ToyIf" { #[child] clauses: Vec<Clause>, #[child] otherwise: Option<NodeId> },
        Function = "ToyFunction" { name: String, #[child] body: Vec<NodeId> },
    }
}

type T = Tree<Toy>;

fn name(tree: &mut T, text: &str) -> NodeId {
    tree.add(Toy::Name { name: text.into() })
}

fn spell(tree: &T, node: NodeId) -> String {
    match tree.kind(node) {
        Toy::Program { body } | Toy::Block { body } => body.iter().map(|n| spell(tree, *n)).collect::<Vec<_>>().join(";"),
        Toy::Name { name } => name.clone(),
        Toy::Binary { left, operator, right } => {
            format!("({}{}{})", spell(tree, left.unwrap()), operator, spell(tree, right.unwrap()))
        }
        Toy::Call { callee, arguments } => {
            let arguments: Vec<String> = arguments.iter().map(|a| a.map(|a| spell(tree, a)).unwrap_or_default()).collect();
            format!("{}({})", spell(tree, callee.unwrap()), arguments.join(","))
        }
        Toy::If { clauses, otherwise } => {
            let mut out = String::new();
            for clause in clauses {
                out.push_str(&format!("if {} {{{}}}", spell(tree, clause.condition.unwrap()), spell(tree, clause.block.unwrap())));
            }
            if let Some(otherwise) = otherwise {
                out.push_str(&format!("else {{{}}}", spell(tree, *otherwise)));
            }
            out
        }
        Toy::Function { name, body } => format!("fn {}{{{}}}", name, body.iter().map(|n| spell(tree, *n)).collect::<Vec<_>>().join(";")),
    }
}

fn sample(tree: &mut T) -> (NodeId, NodeId, NodeId, NodeId) {
    let a = name(tree, "a");
    let b = name(tree, "b");
    let sum = tree.add(Toy::Binary { left: Some(a), operator: "+".into(), right: Some(b) });
    let c = name(tree, "c");
    let program = tree.add(Toy::Program { body: vec![sum, c] });
    (program, sum, a, c)
}

#[test]
fn children_parents_and_walks() {
    let mut tree = T::new();
    let (program, sum, a, c) = sample(&mut tree);
    assert_eq!(tree.children(program), vec![sum, c]);
    assert_eq!(tree.parent(a), Some(sum));
    assert_eq!(tree.tree_root(a), program);
    assert!(tree.is_descendant_of(a, program));
    let b = tree.children(sum)[1];
    // `walk` pops the last child first; `walk_in_order` is the order of the source.
    assert_eq!(tree.walk(program), vec![program, c, sum, b, a]);
    assert_eq!(tree.walk_in_order(program), vec![program, sum, a, b, c]);
    assert_eq!(tree.owning_list(sum), Some((program, "body")));
    assert_eq!(tree.owning_field(a), Some((sum, "left")));
    assert_eq!(tree.owning_list(a), None);
}

#[test]
fn edits_move_versions_and_marks() {
    let mut tree = T::new();
    let (program, sum, a, c) = sample(&mut tree);
    assert_eq!(tree.tree_version(program), 0);
    let d = name(&mut tree, "d");
    assert!(tree.replace_in_parent(a, d));
    assert_eq!(spell(&tree, program), "(d+b);c");
    assert_eq!(tree.parent(d), Some(sum));
    let version = tree.tree_version(program);
    assert!(version > 0);
    assert_eq!(tree.edited_since(program, 0), vec![sum]);
    assert!(tree.written_since(sum, 0) && !tree.written_since(program, 0));
    assert!(!tree.is_attached(a) && tree.is_attached(d));
    assert!(tree.remove_from_parent(c));
    assert!(tree.tree_version(program) > version);
    assert_eq!(tree.edited_since(program, version), vec![program]);
    assert_eq!(spell(&tree, program), "(d+b)");
    // A node that two fields hold is not replaced.
    let shared = name(&mut tree, "s");
    let twice = tree.add(Toy::Binary { left: Some(shared), operator: "*".into(), right: Some(shared) });
    assert_eq!(tree.parent(shared), Some(twice));
    let e = name(&mut tree, "e");
    assert!(!tree.replace_in_parent(shared, e));
    assert_eq!(tree.parent(e), None);
}

#[test]
fn a_node_built_around_program_code_waits_for_its_installation() {
    let mut tree = T::new();
    let (program, sum, a, _) = sample(&mut tree);
    // Building a wrapper around `a` does not take it out of the program ...
    let callee = name(&mut tree, "f");
    let call = tree.add(Toy::Call { callee: Some(callee), arguments: vec![Some(a)] });
    assert_eq!(tree.parent(a), Some(sum));
    // ... until the wrapper is installed.
    assert!(tree.replace_in_parent(a, call));
    assert_eq!(tree.parent(a), Some(call));
    assert_eq!(spell(&tree, program), "(f(a)+b);c");
}

#[test]
fn the_journal_gives_the_tree_back() {
    let mut tree = T::new();
    let (program, sum, a, c) = sample(&mut tree);
    let before = spell(&tree, program);
    let version = tree.tree_version(program);
    let result = tree.undoing(|tree| {
        let d = name(tree, "d");
        tree.replace_in_parent(a, d);
        tree.remove_from_parent(c);
        tree.edit(sum, |kind| {
            if let Toy::Binary { operator, .. } = kind {
                *operator = "-".into();
            }
        });
        let e = name(tree, "e");
        tree.set_body(program, vec![e, sum]);
        spell(tree, program)
    });
    assert_eq!(result, "e;(d-b)");
    assert_eq!(spell(&tree, program), before);
    assert_eq!(tree.parent(a), Some(sum));
    assert_eq!(tree.parent(c), Some(program));
    // The undo is an edit like any other.
    assert!(tree.tree_version(program) > version);
    assert!(!tree.journal_open());
    // Nested blocks undo back to their own mark.
    let (_, outer) = tree.journaled(|tree| {
        tree.remove_from_parent(c);
        tree.undoing(|tree| {
            tree.remove_from_parent(sum);
            assert_eq!(spell(tree, program), "");
        });
        assert_eq!(spell(tree, program), "(a+b)");
    });
    tree.apply_undo(outer);
    assert_eq!(spell(&tree, program), before);
}

#[test]
fn body_edits_and_list_removals_are_one_mutation() {
    let mut tree = T::new();
    let (program, sum, _, c) = sample(&mut tree);
    let d = name(&mut tree, "d");
    let e = name(&mut tree, "e");
    let mut edit = BodyEdit::new(program, "body");
    assert!(!edit.apply(&mut tree));
    edit.splice(c, vec![d, e]);
    edit.splice(sum, vec![]);
    let epoch = tree.mutation_epoch();
    assert!(edit.apply(&mut tree));
    assert_eq!(tree.mutation_epoch(), epoch + 1);
    assert_eq!(spell(&tree, program), "d;e");
    let mut removal = ListRemoval::new();
    assert_eq!(removal.remove(&tree, d).unwrap(), true);
    assert_eq!(removal.remove(&tree, sum).unwrap(), false);
    assert_eq!(spell(&tree, program), "d;e");
    assert!(removal.apply(&mut tree).unwrap());
    assert_eq!(spell(&tree, program), "e");
    // A batch refuses a tree that was edited behind its back.
    let mut removal = ListRemoval::new();
    removal.remove(&tree, e).unwrap();
    tree.set_body(program, vec![e, d]);
    assert!(removal.apply(&mut tree).is_err());
    let mut index = ListIndex::new();
    assert_eq!(index.preceding(&tree, d), Some(e));
    assert_eq!(index.preceding(&tree, e), None);
}

#[test]
fn tuple_lists_and_sparse_lists() {
    let mut tree = T::new();
    let (x, y, z) = (name(&mut tree, "x"), name(&mut tree, "y"), name(&mut tree, "z"));
    let block = tree.add(Toy::Block { body: vec![y] });
    let branch = tree.add(Toy::If { clauses: vec![Clause { condition: Some(x), block: Some(block) }], otherwise: Some(z) });
    let f = name(&mut tree, "f");
    let hole = tree.add(Toy::Call { callee: Some(f), arguments: vec![None, Some(branch)] });
    let program = tree.add(Toy::Program { body: vec![hole] });
    assert_eq!(tree.children(branch), vec![x, block, z]);
    assert_eq!(tree.parent(x), Some(branch));
    assert_eq!(tree.owning_list(x), None);
    assert_eq!(tree.owning_list(branch), Some((hole, "arguments")));
    let w = name(&mut tree, "w");
    assert!(tree.replace_in_parent(x, w));
    assert_eq!(spell(&tree, program), "f(,if w {y}else {z})");
    let copy = tree.clone_node(program);
    assert_eq!(spell(&tree, copy), spell(&tree, program));
    assert!(tree.walk(copy).iter().all(|n| !tree.walk(program).contains(n)));
    assert_eq!(tree.tree_version(copy), 0);
    tree.edit(branch, |kind| {
        if let Toy::If { clauses, .. } = kind {
            clauses.clear();
        }
    });
    assert!(!tree.is_attached(w));
    assert_eq!(spell(&tree, copy), "f(,if w {y}else {z})");
    tree.restore(program, copy).unwrap();
    assert_eq!(spell(&tree, program), "f(,if w {y}else {z})");
}

struct Renamer {
    state: TransformerState,
}

impl Transformer<Toy> for Renamer {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut T, node: NodeId) -> Option<NodeId> {
        match tree.kind(node) {
            Toy::Name { name } if name.len() == 1 => {
                let longer = format!("{}{}", name, name);
                Some(tree.add(Toy::Name { name: longer }))
            }
            _ => generic_visit(self, tree, node),
        }
    }
}

#[test]
fn the_pipeline_iterates_groups_until_stable() {
    let mut tree = T::new();
    let (x, y, z) = (name(&mut tree, "x"), name(&mut tree, "y"), name(&mut tree, "z"));
    let block = tree.add(Toy::Block { body: vec![y] });
    let branch = tree.add(Toy::If { clauses: vec![Clause { condition: Some(x), block: Some(block) }], otherwise: Some(z) });
    let f = name(&mut tree, "f");
    let call = tree.add(Toy::Call { callee: Some(f), arguments: vec![None, Some(branch)] });
    let program = tree.add(Toy::Program { body: vec![call] });
    let pipeline = DeobfuscationPipeline::new(
        vec![
            TransformerGroup::new("late", vec![TransformerSpec::new("Renamer", || Box::new(Renamer { state: TransformerState::new() }))]),
            TransformerGroup::new("early", vec![TransformerSpec::new("Renamer", || Box::new(Renamer { state: TransformerState::new() }))]),
        ],
        &[("late", &["early"])],
        &[],
    )
    .unwrap();
    let steps = pipeline.run(&mut tree, program, 0, &mut Run::new(0)).unwrap();
    assert_eq!(steps, 1);
    assert_eq!(spell(&tree, program), "ff(,if xx {yy}else {zz})");
    assert!(DeobfuscationPipeline::<Toy>::new(vec![], &[("a", &[])], &[]).is_err());
    // A step budget of zero steps is none; one of one step is used up by the second change.
    let (a, b) = (name(&mut tree, "a"), name(&mut tree, "b"));
    tree.set_body(program, vec![a, b]);
    let group = TransformerGroup::new("g", vec![TransformerSpec::new("Renamer", || Box::new(Renamer { state: TransformerState::new() }))]);
    let single = DeobfuscationPipeline::new(vec![group], &[], &[]).unwrap();
    assert_eq!(single.run(&mut tree, program, 5, &mut Run::new(0)).unwrap(), 6);
    let (a, b) = (name(&mut tree, "a"), name(&mut tree, "b"));
    tree.set_body(program, vec![a, b]);
    assert!(matches!(single.run(&mut tree, program, 1, &mut Run::new(1)), Err(Stop::Timeout { .. })));
}

#[test]
fn the_frame_limit_stops_a_deep_visit() {
    let mut tree = T::new();
    let mut node = name(&mut tree, "x");
    for _ in 0..200 {
        let right = name(&mut tree, "y");
        node = tree.add(Toy::Binary { left: Some(node), operator: "+".into(), right: Some(right) });
    }
    let program = tree.add(Toy::Program { body: vec![node] });
    tree.set_frame_limit(100, 0);
    let mut renamer = Renamer { state: TransformerState::new() };
    renamer.visit(&mut tree, program);
    assert!(matches!(tree.take_failure(), Some(Failure::Recursion)));
    tree.set_frame_limit(1000, 0);
    let mut renamer = Renamer { state: TransformerState::new() };
    renamer.visit(&mut tree, program);
    assert!(tree.take_failure().is_none());
    assert!(renamer.changed());
}

fn toy_rule() -> UnitRule<Toy> {
    UnitRule {
        is_unit: |tree, node| matches!(tree.kind(node), Toy::Function { .. }),
        covers: |tree, node, _| matches!(tree.kind(node), Toy::Function { .. }),
        nested_kind: |kind| matches!(kind, Toy::Function { .. }),
    }
}

#[test]
fn units_and_the_units_an_edit_reaches() {
    let mut tree = T::new();
    let a = name(&mut tree, "a");
    let one = name(&mut tree, "one");
    let sum = tree.add(Toy::Binary { left: Some(a), operator: "+".into(), right: Some(one) });
    let inner = tree.add(Toy::Function { name: "inner".into(), body: vec![sum] });
    let b = name(&mut tree, "b");
    let outer = tree.add(Toy::Function { name: "outer".into(), body: vec![inner, b] });
    let c = name(&mut tree, "c");
    let other = tree.add(Toy::Function { name: "other".into(), body: vec![c] });
    let program = tree.add(Toy::Program { body: vec![outer, other] });
    let rule = toy_rule();
    let mut units = UnitTree::of(&tree, program, rule);
    assert_eq!(units.units(), vec![program, outer, inner, other]);
    assert_eq!(units.in_look_order(None), vec![inner, outer, other, program]);
    assert_eq!(units.in_look_order(Some(&[other, inner])), vec![inner, other]);
    assert_eq!(units.holding(inner), Some(outer));
    assert_eq!(covering_unit(&tree, &rule, a, None), inner);
    assert_eq!(covering_unit(&tree, &rule, outer, None), program);
    let walk = units.in_walk_order(Some(&[inner]));
    assert_eq!(walk.order, vec![inner]);
    assert!(walk.through.contains(&outer) && walk.through.contains(&program));
    assert!(walk.holds(outer, inner) && !walk.holds(inner, outer));
    assert_eq!(walk.leading_to(program), &[outer]);
    // An edit in `inner` reaches `inner` alone; a new function is a new unit.
    let since = tree.mutation_epoch();
    let d = name(&mut tree, "d");
    tree.replace_in_parent(a, d);
    let e = name(&mut tree, "e");
    let fresh = tree.add(Toy::Function { name: "fresh".into(), body: vec![e] });
    tree.set_body(other, vec![c, fresh]);
    assert!(units.changed_since(&tree, inner, since, None));
    // The edit lies below the root of a unit nested in `outer`, in code that unit covers.
    assert!(!units.changed_since(&tree, outer, since, None));
    assert!(units.changed_since(&tree, other, since, None));
    let update = reached_units(&tree, &mut units, since);
    // The edit of the body of `other` wrote its root, which the program holds.
    assert_eq!(update.reached, vec![inner, program, other]);
    assert_eq!(update.new, vec![fresh]);
    assert!(update.dropped.is_empty());
    assert!(units.same_as(&UnitTree::of(&tree, program, rule)));
    // Removing a unit drops it and the units nested in it.
    let since = tree.mutation_epoch();
    tree.remove_from_parent(outer);
    let update = reached_units(&tree, &mut units, since);
    assert_eq!(update.dropped.len(), 2);
    assert!(units.same_as(&UnitTree::of(&tree, program, rule)));
}

#[test]
fn python_strings() {
    use super::pystr::*;
    assert_eq!(ord(chr(0xD83D).unwrap()), 0xD83D);
    assert!(is_surrogate(chr(0xDC80).unwrap()));
    assert_eq!(decode(b"a\xffb", "utf8", Errors::SurrogateEscape).unwrap().chars().map(ord).collect::<Vec<_>>(), vec![0x61, 0xDCFF, 0x62]);
    assert_eq!(encode_utf8(&decode(b"a\xff\xc3b", "utf8", Errors::SurrogateEscape).unwrap(), Errors::SurrogateEscape).unwrap(), b"a\xff\xc3b");
    assert!(encode_utf8(&chr(0xD83D).unwrap().to_string(), Errors::SurrogateEscape).is_err());
    assert_eq!(encode_utf8(&chr(0xD83D).unwrap().to_string(), Errors::SurrogatePass).unwrap(), b"\xed\xa0\xbd");
    assert_eq!(decode(b"\x3d\xd8a\x00", "utf-16le", Errors::SurrogatePass).unwrap().chars().map(ord).collect::<Vec<_>>(), vec![0xD83D, 0x61]);
    assert_eq!(decode(b"\x93\xfa", "shift_jis", Errors::Strict).unwrap(), "\u{65e5}");
    assert_eq!(decode(b"\x80", "cp1252", Errors::Strict).unwrap(), "\u{20ac}");
    assert!(decode(b"\x81", "cp1252", Errors::Strict).is_err());
    assert_eq!(decode(b"+AOQ-x", "utf7", Errors::Strict).unwrap(), "\u{e4}x");
    assert!(is_printable('a') && !is_printable('\u{2028}') && !is_printable('\u{ad}') && !is_printable(chr(0xD800).unwrap()));
    assert!(is_digit('\u{b2}') && !is_decimal('\u{b2}') && is_alnum('\u{b2}') && !is_alpha('\u{b2}'));
    assert!(is_space('\u{1f}') && is_space('\u{a0}') && !is_space('\u{200b}'));
    assert_eq!(slice("a\u{e4}b", 1, 2), "\u{e4}");
    assert_eq!(capitalize("pUBLIC"), "Public");
    assert_eq!(compare(&chr(0xD800).unwrap().to_string(), "\u{e000}"), std::cmp::Ordering::Less);
    assert_eq!(float(" 1_0.5 ").unwrap(), 10.5);
    assert!(float("1__0").is_err() && float("").is_err() && int("1.5").is_err());
    assert_eq!(round(2.5).unwrap(), 2.into());
    assert_eq!(round(-3.5).unwrap(), (-4).into());
}

#[test]
fn python_numbers() {
    use super::pynum::*;
    assert_eq!(pow(&Num::int(2), &Num::int(10)).unwrap(), Num::int(1024));
    assert_eq!(pow(&Num::int(2), &Num::int(-1)).unwrap(), Num::Float(0.5));
    assert!(pow(&Num::int(0), &Num::int(-1)).is_err());
    assert!(matches!(pow(&Num::int(-8), &Num::Float(0.5)).unwrap(), Num::Complex(..)));
    assert!(pow(&Num::Float(10.0), &Num::int(400)).is_err());
    assert_eq!(complex_str(1.0, -2.5), "(1-2.5j)");
    assert_eq!(complex_str(0.0, 2.0), "2j");
    assert!(int_str(&num_bigint::BigInt::from(10).pow(4300)).is_err());
    assert!(int_str(&num_bigint::BigInt::from(10).pow(4299)).is_ok());
    assert_eq!(int_from_digits("\u{663}\u{664}").unwrap(), 34.into());
    assert!(int_from_digits("\u{b2}").is_err());
    assert_eq!(truediv(&Num::int(1), &Num::int(4)).unwrap(), Num::Float(0.25));
}
