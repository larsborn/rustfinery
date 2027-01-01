# Tracking binary refinery upstream

Rustfinery is a port of [binary refinery](https://github.com/binref/refinery). Upstream keeps
changing, so this repo records the exact reference commit it is synced to and ships tooling to
port new changes forward.

- **Sync point:** `conformance/upstream.txt` — the refinery commit every vector and port currently
  corresponds to. Advance it only after a batch of upstream changes is ported and the suite is
  green.
- **Reference checkout:** a local clone of refinery (the sibling `../refinery` by default). The
  oracle in `oracle/.venv` is an *editable* install of that checkout, so updating the checkout
  updates the oracle automatically (no reinstall unless dependencies changed). Its `upstream`
  remote is `https://github.com/binref/refinery`.
- **Tool:** `conformance/tools/upstream_sync.py` — reads the reference read-only and prints a port
  work-list. It never writes to the reference checkout.

## The loop

1. **See what is new** (fetches binref, compares the sync point to its `master`):

   ```sh
   python conformance/tools/upstream_sync.py --fetch --rev upstream/master
   ```

   It lists the new commits and every changed file under `refinery/` and `test/`, grouped into
   units, libraries, tests, and other, each with the rustfinery path that most likely owns it.

2. **Advance the reference to the revision you are porting**, so the oracle matches what you port
   against (the editable install picks it up):

   ```sh
   git -C ../refinery merge --ff-only upstream/master     # or checkout the exact commit
   ```

3. **Port each change** against the existing Rust patterns. Run one porting agent per unit or
   library file (see `/port-upstream`, below, or brief agents directly):
   - read the upstream diff for the file (`git -C ../refinery show <commit> -- <path>`);
   - make the equivalent change in the mapped `src/**` file, keeping behaviour byte-identical to
     the reference;
   - if the upstream change is a **bug fix**, the old behaviour was a bug — record it under
     `bugs/` (the upstream-improvement deliverable) and, if a recorded vector encoded the old
     behaviour, it is now stale and must be re-recorded (see below);
   - a **new unit** needs its module, registration in the group `mod.rs`, a feature gate matching
     its group, and an interface (regenerate `src/generated/interfaces.rs` via `dump_units.py` +
     `gen_interfaces.py`);
   - a **removed unit** is dropped from its `mod.rs` and interfaces.

4. **Re-record affected vectors** (the oracle now produces the new reference output):
   - test-suite vectors: `conformance/tools/record.sh` (re-runs refinery's tests through the
     recorder);
   - `extra` vectors: `conformance/tools/ask.py` for new inputs;
   - to refresh the *outputs* of existing single-unit vectors in place after a behaviour change,
     replay them through the oracle (see the `rerecord` helper pattern — replay
     `(unit, argv, input, meta)` and overwrite `outputs`, keeping ids).
   A vector that the reference no longer reproduces deterministically belongs in
   `conformance/divergences.json` with a reason (see `docs/DIVERGENCES.md`).

5. **Green the suite:**

   ```sh
   cargo test --release -- --nocapture
   ```

6. **Refresh the command-line binaries** (full release + reinstall launchers):

   ```sh
   cargo build --release && rf --install ~/bin ""
   ```

7. **Advance the sync point, commit, push:**

   ```sh
   python conformance/tools/upstream_sync.py --set <newHEAD>
   git add -A && git commit -m "Port refinery <shortsha>: <summary>" && git push
   ```

## Automating it

`/port-upstream` (in `.claude/commands/`) runs step 1 and fans out one porting agent per changed
unit/library, then collects their reports. It does **not** advance the sync point or push on its
own — review the suite result first. To check periodically without porting, run step 1 on a
schedule and surface the work-list.
