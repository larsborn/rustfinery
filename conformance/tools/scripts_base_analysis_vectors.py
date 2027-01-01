"""
Differential vectors for the language-independent script analyses of the reference:
`refinery.lib.scripts.analysis.{cfg,dominance,reaching,cycles,components,liveness}`.

Nothing here depends on a language parser. The inputs are

- plain directed graphs over integer vertices (components, generic dominators and
  post-dominators);
- synthetic control-flow graphs drawn edge by edge through the public `CfgBuilder` methods,
  every edge kind and resumption hubs included;
- programs of a toy language (a `Toy` node class on the reference's own `Node` base), built by
  a `CfgBuilder` subclass that drives every shape method and every hook a language overrides
  (`member`, `escape`, `offers`, `handler_body_guard`, `draw`, `body_blocks`, report nodes that
  join `nodes` late, resumable blocks);
- deep toy programs, for which the smallest frame budget the build passes under is recorded.

Every random choice is written into the row, so the Rust replay (`tests/scripts_base_analysis.rs`)
needs no random generator. Run with the oracle interpreter from the repository root:

    oracle/.venv/Scripts/python.exe -I conformance/tools/scripts_base_analysis_vectors.py
"""
from __future__ import annotations

import json
import os
import random
import sys

from dataclasses import dataclass, field
from functools import partial

from refinery.lib.scripts import Block, Node, Script, Statement
from refinery.lib.scripts.analysis.cfg import (
    ArmFlow,
    CfgBuilder,
    CfgEdge,
    CfgNode,
    ControlFlowModel,
    ElementLocator,
    Projection,
    build_control_flow,
    flood,
    flood_labels,
    normal_reach,
    plain_predecessors,
    plain_successors,
    reachable_forward_from_any,
    reachable_forward_labels,
    reachable_from_any,
    walk_reading,
)
from refinery.lib.scripts.analysis.components import Condensation, strongly_connected_components
from refinery.lib.scripts.analysis.cycles import CycleModel, nodes_on_a_cycle
from refinery.lib.scripts.analysis.dominance import DominanceTree, DominatorModel, immediate_dominators
from refinery.lib.scripts.analysis.liveness import solve_liveness
from refinery.lib.scripts.analysis.reaching import ReachabilityQuery

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.join(HERE, '..', 'core')

PROJECTIONS = {'may': Projection.MAY, 'forward': Projection.FORWARD}


# ------------------------------------------------------------------------------------------------
# The toy language
# ------------------------------------------------------------------------------------------------

@dataclass(repr=False, eq=False)
class Toy(Statement):
    kind: str = ''
    label: str = ''
    parts: list[Node | None] = field(default_factory=list)
    body: list[Node] = field(default_factory=list)


LOOPS = ('while', 'over', 'do', 'for')


class ToyBuilder(CfgBuilder):
    """
    A language over `Toy`. Every method does its work inline (no helper of its own), so that the
    frames it costs are the frames of the method itself; the Rust replay counts the same.
    """

    def __init__(self, owner: Node, reporting: bool):
        super().__init__(owner)
        self.reporting = reporting
        self.frames: list[list] = []
        # the report nodes themselves, not their ids: a report node that never joins the graph is
        # dropped, and its id would be handed to the next node made
        self.reports: dict[int, CfgNode] = {}

    def body_blocks(self, owner):
        if isinstance(owner, Toy) and owner.label == 'multi':
            return [part.body for part in owner.parts if part is not None] + [owner.body]
        return [owner.body]

    def draw(self):
        owner = self.cfg.owner
        repeat = isinstance(owner, Toy) and owner.label == 'multi'
        frontier = [self.cfg.entry]
        for index, statements in enumerate(self.body_blocks(owner)):
            if repeat and index == 0:
                head = self.synthetic_node()
                self.link(frontier, head)
                self.link(self.block(statements, [head]), head)
                frontier = [head]
            else:
                frontier = self.block(statements, frontier)
        self.link(frontier, self.cfg.exit)

    def escape(self):
        if not self.reporting or self._handlers or not self.frames:
            return self.unwinding()
        frame = self.frames[-1]
        if frame[1] is None:
            frame[1] = CfgNode(self.cfg, None)
            self.reports[id(frame[1])] = frame[1]
        return frame[1]

    def handler_body_guard(self):
        if not self.reporting:
            return None
        return self.escape()

    def member(self, statement, frontier):
        if not self.reporting or self._handlers:
            return super().member(statement, frontier)
        frame = [statement, None]
        self.frames.append(frame)
        try:
            exits = super().member(statement, frontier)
        finally:
            self.frames.pop()
        report = frame[1]
        if report is not None and report.predecessors:
            self.cfg.nodes.append(report)
            self.exceptional_edge(report, self.cfg.exit)
            exits = [*exits, report]
        return exits

    def offers(self, element, target):
        return id(target) not in self.reports or getattr(element, 'kind', '') != 'safe'

    def statement(self, statement, frontier):
        if isinstance(statement, Block):
            return self.block(statement.body, frontier)
        kind = statement.kind
        parts = statement.parts
        if statement.label and (kind in LOOPS or kind.startswith('switch')):
            self.park_label(statement.label)
        if kind == 'if':
            return self.branch_on(statement, [parts[1], parts[2]], frontier, exhaustive=parts[2] is not None)
        if kind == 'chain':
            count = len(parts) // 2
            clauses = [(statement if index == 0 else parts[2 * index], parts[2 * index + 1]) for index in range(count)]
            otherwise = parts[2 * count] if len(parts) % 2 else None
            return self.branch_chain(clauses, otherwise, frontier)
        if kind == 'while':
            return self.loop_head_tested(statement, parts[0], frontier)
        if kind == 'over':
            return self.loop_over(statement, parts[0], parts[1], parts[2], frontier)
        if kind == 'do':
            return self.loop_tail_tested(statement, parts[0], frontier)
        if kind == 'for':
            return self.loop_counted(parts[0], parts[1], parts[2], parts[3], frontier)
        if kind.startswith('switch'):
            flags = kind.split('-')
            flow = {'e': ArmFlow.EXCLUSIVE, 's': ArmFlow.SEQUENTIAL, 'c': ArmFlow.CUMULATIVE}[flags[1]]
            arms = [[arm] if arm is not None else [] for arm in parts]
            return self.dispatch(
                statement, arms, frontier, arm_flow=flow, exhaustive=flags[2] == '1', iterated=flags[3] == '1')
        if kind.startswith('try'):
            handlers = [(clause, clause.parts[0]) for clause in statement.body]
            finalizer = parts[1]
            return self.guarded(
                parts[0], handlers, finalizer, (finalizer,) if finalizer is not None else (), frontier,
                escapes=kind.endswith('1'))
        if kind.startswith('label'):
            return self.labelled([statement.label], parts[0], frontier, binds_to_body=kind.endswith('1'))
        if kind == 'break':
            return self.jump_out(statement, statement.label or None, frontier)
        if kind == 'continue':
            return self.jump_back(statement, statement.label or None, frontier)
        if kind == 'return':
            return self.terminate(statement, frontier, exceptional=False)
        if kind == 'throw':
            return self.terminate(statement, frontier, exceptional=True)
        if kind.startswith('trap'):
            entry = self.detached_node(statement)
            start = len(self.cfg.nodes)
            self._handlers.append(self.escape())
            exits = self._body(parts[0], [entry])
            self._handlers.pop()
            handling = self.cfg.nodes[start:]
            self.close_handler_set([entry], escapes=kind.endswith('1'))
            self.mark_hub_bound([entry, *handling])
            self._handlers.append(entry)
            with self.resumption(exits):
                for member in statement.body:
                    built = self.member(member, frontier)
                    frontier = self.resume_past(built)
            self._handlers.pop()
            return frontier
        return self.opaque(statement, frontier)


def toy_apart(holder: Node, part: Node) -> bool:
    return isinstance(holder, Toy) and holder.kind == 'fn'


def toy_owns_a_graph(node: Node) -> bool:
    return isinstance(node, Toy) and node.kind == 'fn'


def toy_body_site(owner: Node):
    holder = owner.parent
    if isinstance(holder, Toy) and holder.kind == 'func':
        if holder.label == 'many':
            return holder, True
        if holder.label == 'once':
            return holder, False
    return None


def build_toy(spec: dict) -> tuple[Node, list[Node]]:
    """
    The tree *spec* describes, and its nodes in the preorder of the spec (node, parts, body).
    """
    order: list[Node] = []

    def make(item):
        if item is None:
            return None
        slot = len(order)
        order.append(None)  # type: ignore
        parts = [make(part) for part in item.get('p', [])]
        body = [make(child) for child in item.get('b', [])]
        t = item['t']
        if t == 'S':
            node = Script(body=body)
        elif t == 'B':
            node = Block(body=body)
        else:
            node = Toy(kind=item['k'], label=item.get('l', ''), parts=parts, body=body)
        order[slot] = node
        return node

    root = make(spec)
    return root, order


class ToyGen:
    """
    Random toy programs.
    """

    def __init__(self, rng: random.Random):
        self.rng = rng

    def expr(self):
        return {'t': 'T', 'k': 'expr'}

    def opt_expr(self, p=0.7):
        return self.expr() if self.rng.random() < p else None

    def block(self, depth):
        return {'t': 'B', 'b': self.statements(depth, self.rng.randint(0, 3))}

    def body(self, depth, p=0.85):
        if self.rng.random() > p:
            return None
        if self.rng.random() < 0.6:
            return self.block(depth)
        return self.statement(depth)

    def statements(self, depth, count):
        return [self.statement(depth) for _ in range(count)]

    def label(self):
        return self.rng.choice(['', '', '', 'a', 'b'])

    def statement(self, depth):
        rng = self.rng
        simple = ['stmt', 'stmt', 'safe', 'break', 'continue', 'return', 'throw']
        if depth <= 0:
            kind = rng.choice(simple + ['stmt', 'stmt'])
        else:
            kind = rng.choice(simple + [
                'if', 'chain', 'while', 'over', 'do', 'for', 'switch', 'try', 'label', 'trap', 'func',
                'block', 'if', 'while', 'try', 'trap'])
        d = depth - 1
        if kind in ('stmt', 'safe', 'return', 'throw'):
            return {'t': 'T', 'k': kind, 'p': [self.opt_expr(0.3)]}
        if kind in ('break', 'continue'):
            return {'t': 'T', 'k': kind, 'l': self.label()}
        if kind == 'block':
            return self.block(d)
        if kind == 'if':
            return {'t': 'T', 'k': 'if', 'p': [self.expr(), self.body(d), self.body(d, 0.5)]}
        if kind == 'chain':
            parts = []
            for _ in range(rng.randint(1, 3)):
                parts += [self.expr(), self.body(d)]
            if rng.random() < 0.5:
                parts.append(self.body(d))
            return {'t': 'T', 'k': 'chain', 'p': parts}
        if kind == 'while':
            return {'t': 'T', 'k': 'while', 'l': self.label(), 'p': [self.body(d)]}
        if kind == 'over':
            return {'t': 'T', 'k': 'over', 'l': self.label(),
                    'p': [self.opt_expr(), self.opt_expr(), self.body(d)]}
        if kind == 'do':
            return {'t': 'T', 'k': 'do', 'l': self.label(), 'p': [self.body(d)]}
        if kind == 'for':
            return {'t': 'T', 'k': 'for', 'l': self.label(),
                    'p': [self.opt_expr(), self.opt_expr(), self.opt_expr(), self.body(d)]}
        if kind == 'switch':
            flags = F"switch-{rng.choice('esc')}-{rng.choice('01')}-{rng.choice('01')}"
            arms = [self.body(d, 0.8) for _ in range(rng.randint(0, 4))]
            return {'t': 'T', 'k': flags, 'l': self.label(), 'p': arms}
        if kind == 'try':
            catches = [{'t': 'T', 'k': 'catch', 'p': [self.body(d, 0.8)]} for _ in range(rng.randint(0, 2))]
            final = self.block(d) if rng.random() < 0.5 or not catches else None
            return {'t': 'T', 'k': F"try-{rng.choice('01')}", 'p': [self.body(d), final], 'b': catches}
        if kind == 'label':
            return {'t': 'T', 'k': F"label-{rng.choice('01')}", 'l': rng.choice(['a', 'b']), 'p': [self.body(d)]}
        if kind == 'trap':
            return {'t': 'T', 'k': F"trap-{rng.choice('01')}", 'p': [self.body(d, 0.7)],
                    'b': self.statements(d, rng.randint(0, 3))}
        if kind == 'func':
            fn = {'t': 'T', 'k': 'fn', 'l': '', 'b': self.statements(d, rng.randint(0, 3))}
            if rng.random() < 0.3:
                fn['l'] = 'multi'
                fn['p'] = [self.block(d), None, self.block(d)]
            return {'t': 'T', 'k': 'func', 'l': rng.choice(['', 'many', 'once']), 'p': [fn]}
        raise AssertionError(kind)

    def program(self, depth):
        return {'t': 'S', 'b': self.statements(depth, self.rng.randint(1, 5))}


# ------------------------------------------------------------------------------------------------
# Synthetic graphs
# ------------------------------------------------------------------------------------------------

class SynthBuilder(CfgBuilder):
    def body_blocks(self, owner):
        return []


KIND_OPS = {
    'normal': None,
    'error': None,
    'hub': None,
    'forward': None,
    'kind3': CfgEdge.NORMAL | CfgEdge.ERROR_CARRYING,
    'kind9': CfgEdge.NORMAL | CfgEdge.RESUMPTION_FORWARD,
    'kind6': CfgEdge.ERROR_CARRYING | CfgEdge.RESUMPTION_HUB,
}


def random_ops(rng: random.Random) -> list:
    """
    A list of builder operations over a fresh graph whose nodes 0 and 1 are entry and exit.
    """
    ops: list = []
    count = 2
    for _ in range(rng.randint(1, 14)):
        if rng.random() < 0.15:
            ops.append(['hub'])
        else:
            ops.append(['node'])
        count += 1
    weights = rng.choice([
        ['normal'] * 6 + ['error', 'forward', 'hub', 'kind3'],
        ['normal'] * 3 + ['error', 'error', 'forward', 'hub', 'kind3', 'kind9', 'kind6'],
        ['normal'],
    ])
    for _ in range(rng.randint(0, count * 2 + 2)):
        source = rng.randrange(count)
        target = rng.randrange(count)
        ops.append(['edge', source, target, rng.choice(weights)])
    if rng.random() < 0.4:
        ops.append(['mark', rng.sample(range(count), rng.randint(1, min(3, count)))])
    return ops


def apply_ops(builder: CfgBuilder, ops: list) -> list[CfgNode]:
    nodes = [builder.cfg.entry, builder.cfg.exit]
    for op in ops:
        if op[0] == 'node':
            nodes.append(builder.synthetic_node())
        elif op[0] == 'hub':
            nodes.append(builder.resumption_hub())
        elif op[0] == 'edge':
            _, s, t, kind = op
            source, target = nodes[s], nodes[t]
            if kind == 'normal':
                builder.add_edge(source, target)
            elif kind == 'error':
                builder.exceptional_edge(source, target)
            elif kind == 'hub':
                builder.resumption_hub_edge(source, target)
            elif kind == 'forward':
                builder.resumption_forward_edge(source, target)
            else:
                builder.kind_edge(source, target, KIND_OPS[kind])
        elif op[0] == 'mark':
            builder.mark_hub_bound([nodes[i] for i in op[1]])
    return nodes


def synth_graph(ops: list):
    builder = SynthBuilder(Script())
    apply_ops(builder, ops)
    return builder.build()


# ------------------------------------------------------------------------------------------------
# What is asked of one graph
# ------------------------------------------------------------------------------------------------

def analyze(graph, rng: random.Random) -> dict:
    nodes = list(graph.nodes)
    n = len(nodes)
    pos = {id(node): index for index, node in enumerate(nodes)}

    def p(node):
        return pos.get(id(node), -1)

    def ids(found):
        return sorted(pos[key] for key in found if key in pos)

    def node_list(found):
        return [p(node) for node in found]

    out: dict = {}
    out['carries'] = graph.carries_resumption
    out['hub_bound'] = ids(graph.hub_bound)
    out['structure'] = [
        [node.is_resumption_hub, node.is_hub_bound, node_list(node.successors), node_list(node.predecessors)]
        for node in nodes
    ]
    kinds = []
    for node in nodes:
        seen = set()
        for target in node.successors:
            if id(target) in seen:
                continue
            seen.add(id(target))
            kinds.append([
                p(node), p(target), graph.edge_kind(node, target).value,
                graph.completes_into(node, target), graph.is_exceptional(node, target),
                graph.raise_taken(node, target)])
    out['kinds'] = kinds
    out['pair_kinds'] = [
        [a, b, graph.edge_kind(nodes[a], nodes[b]).value, graph.completes_into(nodes[a], nodes[b]),
         graph.raise_taken(nodes[a], nodes[b])]
        for a, b in [(rng.randrange(n), rng.randrange(n)) for _ in range(5)]]
    per_node = []
    for node in nodes:
        normal, raising = graph.exit_reach(node)
        per_node.append([
            ids(normal), ids(raising),
            node_list(plain_successors(node)), node_list(plain_predecessors(node)),
            node_list(Projection.FORWARD.successors(node)), node_list(Projection.FORWARD.predecessors(node)),
            [walk_reading(node, forward=f, projection=pr).name for f in (True, False) for pr in PROJECTIONS.values()],
        ])
    out['per_node'] = per_node
    for name, projection in PROJECTIONS.items():
        condensation = graph.condensation(projection)
        out[F'condensation_{name}'] = {
            'components': [node_list(component) for component in condensation.components],
            'looped': [condensation.looped(i) for i in range(len(condensation.components))],
            'down': [list(condensation.downstream(i)) for i in range(len(condensation.components))],
            'up': [list(condensation.upstream(i)) for i in range(len(condensation.components))],
            'number': [condensation.number_of(node) for node in nodes],
            'size': [condensation.size_up_to(i) for i in range(len(condensation.components))],
        }
    out['on_cycle'] = ids(nodes_on_a_cycle(graph))
    floods = []
    for _ in range(6):
        sources = [rng.randrange(n) for _ in range(rng.randint(1, 3))]
        row = [sources]
        for forward in (True, False):
            for projection in PROJECTIONS.values():
                row.append(ids(flood([nodes[i] for i in sources], forward=forward, projection=projection)))
        row.append(ids(reachable_from_any([nodes[i] for i in sources])))
        row.append(ids(reachable_forward_from_any(graph, [nodes[i] for i in sources])))
        barrier = [rng.randrange(n) for _ in range(rng.randint(0, 2))]
        row.append(barrier)
        row.append(ids(normal_reach([nodes[i] for i in sources], barrier=[nodes[i] for i in barrier])))
        floods.append(row)
    out['floods'] = floods
    labels = []
    for _ in range(3):
        mapping = {}
        for label in rng.sample(['x', 'y', 'z', 'w'], rng.randint(1, 3)):
            mapping[label] = [rng.randrange(n) for _ in range(rng.randint(0, 3))]
        row = {'sources': mapping, 'answers': []}
        for forward in (True, False):
            for projection in PROJECTIONS.values():
                reach = flood_labels(
                    {label: [nodes[i] for i in found] for label, found in mapping.items()},
                    forward=forward, projection=projection)
                row['answers'].append({
                    label: ''.join('1' if reach.reaches(label, node) else '0' for node in nodes)
                    for label in ['x', 'y', 'z', 'w']})
        reach = reachable_forward_labels(graph, {label: [nodes[i] for i in found] for label, found in mapping.items()})
        row['answers'].append({
            label: ''.join('1' if reach.reaches(label, node) else '0' for node in nodes)
            for label in ['x', 'y', 'z', 'w']})
        labels.append(row)
    out['labels'] = labels
    # dominance
    dominators = DominatorModel(ControlFlowModel({id(graph.owner): graph}, lambda holder, part: False))
    for name, projection in PROJECTIONS.items():
        tree = DominanceTree(graph, projection)
        by_id = {id(node): node for node in [graph.entry, *nodes]}
        out[F'dom_{name}'] = {
            'idom': [[p(by_id[key]), p(by_id[value])] for key, value in tree.idom.items()],
            'interval': [tree.interval(node) for node in nodes],
            'dominates': [''.join('1' if tree.dominates(a, b) else '0' for b in nodes) for a in nodes],
            'reached': ids(tree.reached),
            'model': [''.join('1' if dominators.dominates_node(graph, a, b, projection) else '0' for b in nodes)
                      for a in nodes],
            'from_entry': ids(dominators.reached_from_entry(graph, projection)),
        }
    idom, order = immediate_dominators(graph.exit, Projection.MAY.predecessors, Projection.MAY.successors)
    out['postdom'] = {'idom': [[p(k), p(v)] for k, v in idom.items()], 'order': node_list(order)}
    # liveness
    domain = list(range(6))
    sets = [[sorted(rng.sample(domain, rng.randint(0, 2))), sorted(rng.sample(domain, rng.randint(0, 2)))]
            for _ in nodes]

    def node_sets(g, node):
        use, kill = sets[pos[id(node)]]
        return set(use), set(kill)

    live_in, live_out = solve_liveness(graph, node_sets)
    out['liveness'] = {
        'sets': sets,
        'in': [sorted(live_in[id(node)]) for node in nodes],
        'out': [sorted(live_out[id(node)]) for node in nodes],
    }
    # reaching: one query per projection, asked a sequence of questions
    reaching = {}
    for name, projection in PROJECTIONS.items():
        query = ReachabilityQuery(dominators, projection)
        ops = []
        for _ in range(24):
            what = rng.choice(['between', 'between', 'between', 'reach', 'def', 'defs', 'order'])
            if what == 'between':
                s, t = rng.randrange(n), rng.randrange(n)
                cands = [rng.randrange(n) for _ in range(rng.randint(0, 4))]
                excl = rng.choice([None, None, s, rng.randrange(n)])
                result = query.any_between(
                    graph, nodes[s], nodes[t], {id(nodes[i]) for i in cands},
                    excluding=None if excl is None else nodes[excl])
                ops.append([what, s, t, cands, excl, result])
            elif what == 'reach':
                s = rng.randrange(n)
                forward = rng.random() < 0.5
                ops.append([what, s, forward, ids(query.reachable(nodes[s], forward=forward))])
            else:
                use = rng.randrange(n)
                defs = [[rng.randrange(40), rng.randrange(n)] for _ in range(rng.randint(0, 4))]
                kills = [rng.randrange(n) for _ in range(rng.randint(0, 2))]
                definitions = [(value, nodes[i]) for value, i in defs]
                kill_ids = [id(nodes[i]) for i in kills]
                if what == 'def':
                    result = query.reaching_definition(graph, nodes[use], definitions, kill_ids)
                    ops.append([what, use, defs, kills, result])
                elif what == 'defs':
                    result = query.reaching_definitions(graph, nodes[use], definitions, kill_ids)
                    ops.append([what, use, defs, kills, result])
                else:
                    on_entry = rng.random() < 0.5
                    result = query.order(graph, definitions).reaching(nodes[use], kill_ids, on_entry=on_entry)
                    ops.append([what, use, defs, kills, on_entry, result])
        reaching[name] = ops
    out['reaching'] = reaching
    return out


# ------------------------------------------------------------------------------------------------
# Sections
# ------------------------------------------------------------------------------------------------

class V:
    __slots__ = ('index',)

    def __init__(self, index):
        self.index = index


def random_digraph(rng: random.Random, n: int, density: float) -> list[list[int]]:
    edges = [[] for _ in range(n)]
    for a in range(n):
        for _ in range(rng.randint(0, max(1, int(density * 4)))):
            if rng.random() < density:
                edges[a].append(rng.randrange(n))
    if rng.random() < 0.3 and n:
        edges[0].append(0)
    if rng.random() < 0.3 and n and edges[0]:
        edges[0].append(edges[0][0])
    return edges


def dag(rng: random.Random, n: int) -> list[list[int]]:
    edges = [[] for _ in range(n)]
    for a in range(n):
        for b in range(a + 1, n):
            if rng.random() < 0.25:
                edges[a].append(b)
    return edges


def components_rows(rng: random.Random) -> list[dict]:
    rows = []
    for case in range(400):
        n = rng.randint(1, 24)
        edges = dag(rng, n) if case % 4 == 0 else random_digraph(rng, n, rng.choice([0.2, 0.4, 0.7]))
        vertices = [V(i) for i in range(n)]

        def successors(vertex, edges=edges, vertices=vertices):
            return [vertices[j] for j in edges[vertex.index]]

        starts = [rng.randrange(n) for _ in range(rng.randint(1, 4))]
        scc = strongly_connected_components([vertices[i] for i in starts], successors)
        condensation = Condensation([vertices[i] for i in starts], successors)
        count = len(condensation.components)
        row = {
            'n': n, 'edges': edges, 'starts': starts,
            'scc': [[v.index for v in component] for component in scc],
            'components': [[v.index for v in component] for component in condensation.components],
            'number': [condensation.number_of(v) for v in vertices],
            'looped': [condensation.looped(i) for i in range(count)],
            'down': [list(condensation.downstream(i)) for i in range(count)],
            'up': [list(condensation.upstream(i)) for i in range(count)],
            'size': [condensation.size_up_to(i) for i in range(count)],
        }
        for downstream in (True, False):
            union = condensation.accumulate(
                lambda number: frozenset(v.index for v in condensation.components[number]),
                frozenset.__or__, downstream=downstream)
            total = condensation.accumulate(lambda number: number + 1, int.__add__, downstream=downstream)
            row[F'acc_{downstream}'] = [sorted(value) for value in union]
            row[F'sum_{downstream}'] = total
        if count:
            passing = sorted(rng.sample(range(count), rng.randint(0, min(3, count))))
            row['passing'] = passing
            for downstream in (True, False):
                memo: dict[int, bool] = {}
                asks = []
                for number in [rng.randrange(count) for _ in range(4)]:
                    calls: list[int] = []

                    def test(c, calls=calls):
                        calls.append(c)
                        return c in passing

                    asks.append([number, condensation.holds(number, test, memo, downstream=downstream), calls])
                row[F'holds_{downstream}'] = asks
                limit = rng.randrange(count)
                memo = {}
                asks = []
                for number in [rng.randrange(count) for _ in range(4)]:
                    calls = []

                    def test(c, calls=calls):
                        calls.append(c)
                        return c in passing

                    result = condensation.found_within(number, test, memo, downstream=downstream, limit=limit)
                    asks.append([number, result, calls])
                row[F'within_{downstream}'] = {'limit': limit, 'asks': asks, 'memo': sorted(memo.items())}
        rows.append(row)
    return rows


def dominator_rows(rng: random.Random) -> list[dict]:
    rows = []
    for case in range(400):
        n = rng.randint(1, 22)
        edges = dag(rng, n) if case % 5 == 0 else random_digraph(rng, n, rng.choice([0.2, 0.4, 0.7]))
        vertices = [V(i) for i in range(n)]
        preds = [[] for _ in range(n)]
        for a, targets in enumerate(edges):
            for b in targets:
                preds[b].append(a)
        entry = rng.randrange(n)
        exit_ = rng.randrange(n)
        idom, order = immediate_dominators(
            vertices[entry],
            lambda v: [vertices[j] for j in edges[v.index]],
            lambda v: [vertices[j] for j in preds[v.index]])
        post, post_order = immediate_dominators(
            vertices[exit_],
            lambda v: [vertices[j] for j in preds[v.index]],
            lambda v: [vertices[j] for j in edges[v.index]])
        rows.append({
            'n': n, 'edges': edges, 'entry': entry, 'exit': exit_,
            'idom': [[k.index, v.index] for k, v in idom.items()], 'order': [v.index for v in order],
            'post': [[k.index, v.index] for k, v in post.items()], 'post_order': [v.index for v in post_order],
        })
    return rows


def synth_rows(rng: random.Random) -> list[dict]:
    rows = []
    for _ in range(260):
        ops = random_ops(rng)
        graph = synth_graph(ops)
        row = {'ops': ops, 'analysis': analyze(graph, rng)}
        rows.append(row)
    # a source of another body is refused
    a = synth_graph([['node']])
    b = synth_graph([['node']])
    for fn in ('reachable_forward_from_any', 'reachable_forward_labels'):
        try:
            if fn == 'reachable_forward_from_any':
                reachable_forward_from_any(a, [b.entry])
            else:
                reachable_forward_labels(a, {'x': [b.entry]})
        except ValueError as error:
            rows.append({'refused': fn, 'error': str(error)})
        else:
            raise AssertionError
    return rows


def toy_structure(graphs: dict, order: list[Node]) -> list:
    index = {id(node): i for i, node in enumerate(order)}
    out = []
    for graph in graphs.values():
        nodes = list(graph.nodes)
        pos = {id(node): i for i, node in enumerate(nodes)}

        def p(node):
            return pos.get(id(node), -1)

        statements = [node for node in order if graph.built_for(node) is not None or graph.completion_of(node) is not None]
        out.append({
            'owner': index[id(graph.owner)],
            'elements': [None if node.element is None else index[id(node.element)] for node in nodes],
            'completions': [
                [index[id(s)], None if graph.completion_of(s) is None else [p(x) for x in graph.completion_of(s)]]
                for s in statements],
            'spans': [
                [index[id(s)], None if graph.built_for(s) is None else [p(x) for x in graph.built_for(s)]]
                for s in statements],
            'node_of': [[i, p(graph.node_of(node)) if graph.node_of(node) is not None else None]
                        for i, node in enumerate(order)],
        })
    return out


def toy_rows(rng: random.Random) -> list[dict]:
    rows = []
    gen = ToyGen(rng)
    for case in range(260):
        spec = gen.program(rng.choice([1, 2, 2, 3, 3, 4]))
        reporting = case % 2 == 1
        root, order = build_toy(spec)
        builder = partial(ToyBuilder, reporting=reporting)
        graphs = build_control_flow(root, builder, toy_owns_a_graph)
        again = build_control_flow(root, builder, toy_owns_a_graph)
        index = {id(node): i for i, node in enumerate(order)}
        model = ControlFlowModel(graphs, toy_apart)
        dominators = DominatorModel(model)
        cycles = CycleModel(model, toy_body_site)
        lexical = CycleModel(model)
        row: dict = {'spec': spec, 'reporting': reporting}
        row['graphs'] = toy_structure(graphs, order)
        row['same'] = [g.same_as(h) for g, h in zip(graphs.values(), again.values())]
        row['same_cross'] = [g.same_as(h) for g, h in zip(graphs.values(), list(again.values())[1:])]
        located = []
        for node in order:
            found = model.locate(node)
            around = model.graph_around(node)
            located.append([
                None if found is None else [index[id(found[0].owner)], list(found[0].nodes).index(found[1])],
                None if around is None else index[id(around.owner)],
                cycles.repeats(node), lexical.repeats(node),
                model.built_from(node),
            ])
        row['located'] = located
        lists = [list(node.body) for node in order if isinstance(node, (Script, Block)) or (isinstance(node, Toy) and node.body)]
        statements = [s for body in lists for s in body]
        row['never_runs'] = [dominators.never_runs(s) for s in statements]
        row['completes'] = [dominators.completes(s) for s in statements]
        row['never_running'] = [[index[id(s)] for s in dominators.never_running(body)] for body in lists]
        pairs = []
        for _ in range(30):
            a, b = rng.randrange(len(order)), rng.randrange(len(order))
            pairs.append([a, b, dominators.dominates(order[a], order[b]), dominators.strictly_dominates(order[a], order[b])])
        row['pairs'] = pairs
        builders = []
        for graph in graphs.values():
            nodes = list(graph.nodes)
            members = [s for s in statements if graph.built_for(s) is not None]
            for _ in range(3):
                chosen = rng.sample(members, rng.randint(0, min(3, len(members)))) if members else []
                if rng.random() < 0.2:
                    chosen.append(order[rng.randrange(len(order))])
                holds = graph.builder_of(chosen)
                builders.append([
                    index[id(graph.owner)], [index[id(s)] for s in chosen],
                    None if holds is None else ''.join('1' if holds(node) else '0' for node in nodes)])
        row['builder_of'] = builders
        locator = ElementLocator(graphs, toy_apart)
        other = ElementLocator(again, toy_apart)
        row['locator_same'] = locator.same_as(other)
        first = next(iter(graphs.values()))
        locator.update([first], [])
        row['after_drop'] = [locator.node_of(node) is not None for node in order]
        second = next(iter(again.values()))
        locator.update([], [second])
        row['after_add'] = [
            None if locator.node_of(node) is None else list(second.nodes).index(locator.node_of(node))
            if any(x is locator.node_of(node) for x in second.nodes) else -1
            for node in order]
        row['analysis'] = [analyze(graph, rng) for graph in graphs.values()]
        rows.append(row)
    return rows


def long_ops(rng: random.Random, n: int) -> list:
    """
    A long body: a chain with loops closed over it, forward skips, error edges and resumption hubs.
    """
    ops: list = [['node'] for _ in range(n)]
    ops.append(['edge', 0, 2, 'normal'])
    for i in range(2, n + 1):
        ops.append(['edge', i, i + 1 if i + 1 < n + 2 else 1, 'normal'])
    for _ in range(n // 8):
        a = rng.randrange(2, n + 2)
        b = rng.randrange(2, n + 2)
        ops.append(['edge', max(a, b), min(a, b), 'normal'])
    for _ in range(n // 10):
        a = rng.randrange(2, n + 2)
        ops.append(['edge', a, min(a + rng.randint(2, 20), n + 1), rng.choice(['normal', 'error', 'kind3'])])
    if rng.random() < 0.5:
        ops.append(['hub'])
        hub = n + 2
        for _ in range(n // 6):
            ops.append(['edge', rng.randrange(2, n + 2), hub, 'normal'])
            ops.append(['edge', hub, rng.randrange(2, n + 2), 'hub'])
        for _ in range(n // 6):
            a = rng.randrange(2, n + 1)
            ops.append(['edge', a, a + 1, 'forward'])
        ops.append(['mark', [rng.randrange(2, n + 2) for _ in range(3)]])
    return ops


def reach_rows(rng: random.Random) -> list[dict]:
    """
    Long sequences of questions on one query per projection over long bodies, so that every memo
    of `ReachabilityQuery` (walks kept per candidate set, spent sources flooded, orders kept) is
    asked again and again.
    """
    rows = []
    for _ in range(24):
        n = rng.choice([40, 120, 300])
        ops = long_ops(rng, n)
        graph = synth_graph(ops)
        nodes = list(graph.nodes)
        dominators = DominatorModel(ControlFlowModel({id(graph.owner): graph}, lambda holder, part: False))
        count = len(nodes)
        pools = [[rng.randrange(count) for _ in range(rng.randint(1, 6))] for _ in range(6)]
        definitions = [[[rng.randrange(30), rng.randrange(count)] for _ in range(rng.randint(1, 8))] for _ in range(4)]
        sources = [rng.randrange(count) for _ in range(4)]
        answers = {}
        for name, projection in PROJECTIONS.items():
            query = ReachabilityQuery(dominators, projection)
            asked = []
            for _ in range(160):
                what = rng.random()
                if what < 0.6:
                    s = rng.choice(sources) if rng.random() < 0.7 else rng.randrange(count)
                    t = rng.randrange(count)
                    cands = rng.choice(pools)
                    excl = rng.choice([None, s, rng.choice(cands)])
                    result = query.any_between(
                        graph, nodes[s], nodes[t], {id(nodes[i]) for i in cands},
                        excluding=None if excl is None else nodes[excl])
                    asked.append(['between', s, t, cands, excl, result])
                else:
                    defs = rng.choice(definitions)
                    use = rng.randrange(count)
                    kills = rng.choice([[], [], rng.choice(pools)])
                    on_entry = rng.random() < 0.3
                    result = query.order(graph, [(v, nodes[i]) for v, i in defs]).reaching(
                        nodes[use], [id(nodes[i]) for i in kills], on_entry=on_entry)
                    asked.append(['order', use, defs, kills, on_entry, result])
            answers[name] = asked
        rows.append({'ops': ops, 'reaching': answers})
    return rows


def depth_at_call() -> int:
    frame = sys._getframe(1)
    depth = 0
    while frame is not None:
        depth += 1
        frame = frame.f_back
    return depth


def passes(root, reporting: bool, budget: int) -> bool:
    depth = depth_at_call()  # the frames below the call of `build_control_flow`, this one included
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(depth + budget)
    try:
        build_control_flow(root, partial(ToyBuilder, reporting=reporting), toy_owns_a_graph)
    except RecursionError:
        return False
    finally:
        sys.setrecursionlimit(old)
    return True


def nested(kind: str, depth: int) -> dict:
    inner: dict = {'t': 'T', 'k': 'stmt'}
    for level in range(depth):
        if kind == 'if':
            inner = {'t': 'T', 'k': 'if', 'p': [{'t': 'T', 'k': 'expr'}, inner, None]}
        elif kind == 'ifelse':
            inner = {'t': 'T', 'k': 'if', 'p': [{'t': 'T', 'k': 'expr'}, {'t': 'T', 'k': 'stmt'}, inner]}
        elif kind == 'block':
            inner = {'t': 'B', 'b': [inner]}
        elif kind == 'while':
            inner = {'t': 'T', 'k': 'while', 'p': [{'t': 'B', 'b': [inner, {'t': 'T', 'k': 'break'}]}]}
        elif kind == 'do':
            inner = {'t': 'T', 'k': 'do', 'l': 'a', 'p': [inner]}
        elif kind == 'for':
            inner = {'t': 'T', 'k': 'for', 'p': [{'t': 'T', 'k': 'expr'}, None, None, inner]}
        elif kind == 'over':
            inner = {'t': 'T', 'k': 'over', 'p': [{'t': 'T', 'k': 'expr'}, {'t': 'T', 'k': 'expr'}, inner]}
        elif kind == 'chain':
            inner = {'t': 'T', 'k': 'chain', 'p': [{'t': 'T', 'k': 'expr'}, inner, {'t': 'T', 'k': 'expr'}, None, inner]}
        elif kind == 'switch':
            inner = {'t': 'T', 'k': 'switch-c-0-1', 'p': [inner, {'t': 'T', 'k': 'continue'}]}
        elif kind == 'try':
            inner = {'t': 'T', 'k': 'try-1', 'p': [inner, {'t': 'B', 'b': [{'t': 'T', 'k': 'stmt'}]}],
                     'b': [{'t': 'T', 'k': 'catch', 'p': [{'t': 'T', 'k': 'throw'}]}]}
        elif kind == 'tryjump':
            inner = {'t': 'T', 'k': 'while', 'p': [{'t': 'T', 'k': 'try-0', 'p': [
                {'t': 'B', 'b': [inner, {'t': 'T', 'k': 'break'}, {'t': 'T', 'k': 'return'}]},
                {'t': 'B', 'b': []}], 'b': []}]}
        elif kind == 'label':
            inner = {'t': 'T', 'k': F'label-{level % 2}', 'l': 'a', 'p': [
                {'t': 'B', 'b': [inner, {'t': 'T', 'k': 'break', 'l': 'a'}]}]}
        elif kind == 'trap':
            inner = {'t': 'T', 'k': 'trap-1', 'p': [{'t': 'T', 'k': 'stmt'}],
                     'b': [{'t': 'T', 'k': 'stmt'}, inner]}
        elif kind == 'mixed':
            inner = _wrap(['if', 'while', 'try', 'trap', 'switch', 'block', 'do', 'label'][level % 8], inner)
        else:
            raise AssertionError(kind)
    return {'t': 'S', 'b': [{'t': 'T', 'k': 'stmt'}, inner, {'t': 'T', 'k': 'stmt'}]}


def _wrap(kind: str, inner: dict) -> dict:
    shell = nested(kind, 1)['b'][1]
    text = json.dumps(shell)
    marker = json.dumps({'t': 'T', 'k': 'stmt'})
    position = text.find(marker)
    # the innermost statement of a one-level shell is the first plain statement in it
    return json.loads(text[:position] + json.dumps(inner) + text[position + len(marker):])


def flatten(spec: dict | None, out: list | None = None) -> list:
    """
    *spec* as a flat preorder list, for a spec nested deeper than a JSON reader likes: a node is
    `[t, k, l, number of parts, number of body items]` followed by its parts (`["N"]` for an absent
    one) and its body.
    """
    if out is None:
        out = []
    if spec is None:
        out.append(['N'])
        return out
    parts = spec.get('p', [])
    body = spec.get('b', [])
    out.append([spec['t'], spec.get('k', ''), spec.get('l', ''), len(parts), len(body)])
    for part in parts:
        flatten(part, out)
    for child in body:
        flatten(child, out)
    return out


def recursion_rows() -> list[dict]:
    rows = []
    shapes = ['if', 'ifelse', 'block', 'while', 'do', 'for', 'over', 'chain', 'switch', 'try', 'tryjump',
              'label', 'trap', 'mixed']
    for shape in shapes:
        for depth in (3, 10, 37):
            spec = nested(shape, depth) if shape != 'chain' else nested(shape, min(depth, 10))
            for reporting in (False, True):
                root, _ = build_toy(spec)
                low, high = 1, 64
                while passes(root, reporting, high) is False:
                    low, high = high, high * 2
                while low < high:
                    middle = (low + high) // 2
                    if passes(root, reporting, middle):
                        high = middle
                    else:
                        low = middle + 1
                assert passes(root, reporting, low) and not passes(root, reporting, low - 1)
                rows.append({'shape': shape, 'depth': depth, 'reporting': reporting, 'flat': flatten(spec), 'budget': low})
    return rows


def write(name: str, rows: list[dict]) -> None:
    path = os.path.join(CORE, name)
    with open(path, 'w', encoding='utf8', newline='\n') as stream:
        for row in rows:
            stream.write(json.dumps(row, separators=(',', ':')))
            stream.write('\n')
    print(F'{name}: {len(rows)} rows, {os.path.getsize(path)} bytes')


def main():
    sys.setrecursionlimit(10000)
    write('scripts_base_analysis_components.jsonl', components_rows(random.Random(0xC0FFEE)))
    write('scripts_base_analysis_dominators.jsonl', dominator_rows(random.Random(0xD0D0)))
    write('scripts_base_analysis_synth.jsonl', synth_rows(random.Random(0x5EED)))
    write('scripts_base_analysis_toy.jsonl', toy_rows(random.Random(0x70E)))
    write('scripts_base_analysis_frames.jsonl', recursion_rows())
    write('scripts_base_analysis_reach.jsonl', reach_rows(random.Random(0xBE7)))


if __name__ == '__main__':
    main()
