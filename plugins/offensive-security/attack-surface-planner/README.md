# Passive scope and inventory reconciliation

The stable `attack-surface-planner` package ID now exposes supplied-file review
only. It reads pinned local Azure, Entra, DNS/CT and endpoint JSON exports and
records provenance, scope exclusions, unresolved ownership, and passive review
hypotheses. No target collection, active discovery, worker, laboratory or cloud
API is supported.

## Usage

From the repository root:

```sh
python3 plugins/offensive-security/attack-surface-planner/scripts/run_playback.py
python3 plugins/offensive-security/attack-surface-planner/scripts/validate-package.py
```

The fixture playback checks four in-scope, three excluded and one unresolved
record, deterministic rerun output, zero network requests, and rejection of active
mode. Its local planner produces review data only. Assertions of scope and
ownership are not independently verified; proposed reviews do not establish
exposure, exploitability or complete inventory.

## Data flow and contracts

The retained workflow reads local inputs and produces local review evidence. No
engine dispatch or target interaction occurs.

| Artifact | Purpose | Producer | Consumer | Validation |
| --- | --- | --- | --- | --- |
| Supplied scope and exports | Preserve declared scope and passive observations | Local fixture sources | Passive reconciler | Source hashes and explicit exclusions |
| Passive review result | Record unresolved ownership and review hypotheses | Passive reconciler | Operator review | Deterministic counts and active-mode rejection |

See the [playbook](docs/PLAYBOOK.md) and [verification](docs/VERIFICATION.md).
