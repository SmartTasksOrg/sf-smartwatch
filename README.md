# sf-smartwatch — measure how densely your agents talk to each other — contagion early warning

**Quantify inter-agent coupling density per window, so runaway chatter and cascade risk show up before the cascade.**

```
pip install sf-smartwatch        # one command · imports out of the box
```

Keywords: multi-agent coupling · inter-agent communication density · cascade early warning · agent chatter monitor · contagion risk · coordination overhead · swarm observability.

🏛 **Maps to:** NIST AI RMF MEASURE · ISO 27001 A.8.16 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smartwatch** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** none declared â€” this repo stands alone at the base of its chain.

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  sf_smartwatch([sf-smartwatch]):::self
  fam([SmartTasks / IAIso family]) -.composes with.- sf_smartwatch
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## 🔎 Symptoms you may be seeing

- Your agents are **talking to each other more and more** and you have no number for it.
- A **cascade/contagion** spread through tight coupling you couldn't see coming.
- Coordination overhead is **growing** and nothing flags it.
- You want an **early-warning metric** for runaway inter-agent chatter.

## 👥 Who this is for

Operators of multi-agent systems who need to see coupling density rise before it becomes a cascade.

## ⚠️  The problem

Cascades travel on coupling. When agents talk densely enough, one failure or one strategy spreads fleet-wide. Density has to be a measured number with a threshold — not something you infer after the incident.

## 🔥  The risk

| if this happens … | area | unchecked |
|---|---|:--:|
| rising coupling density | cascade risk | ✕ unseen |
| runaway chatter | coordination overhead | ✕ unmetered |
| contagion precursor | early warning | ✕ none |

## ✅  The solution

```python
from sf_smartwatch import density_micro
density_micro(messages=80,  possible_pairs=10, window_ms=1000)   # coupling, millionths/pair/sec
density_micro(messages=800, possible_pairs=10, window_ms=1000)   # rises as chatter grows
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| message counts per window | `density_micro(messages, possible_pairs, window_ms)` |
| a streaming monitor | `Engine(policy)` → `add()` / `snapshot()` |
| calibrated thresholds | `calibrate(...)` / `calibrated_policy(...)` |
| an audit trail | `verify_file(...)` |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ imports out of the box
 ✓ density is a deterministic metric that rises with chatter
 ✓ symptom tests pass — density climbs as inter-agent messages grow
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| the fleet pressure view | **sf-smartfabric** |
| kill at threshold | **sf-smartswitch** |
| bound each agent | **iaiso** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Part of the IAIso / Smart family. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
