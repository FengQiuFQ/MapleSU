# Agent skills

Consolidated evaluation of the skills this project has looked at, grouped by purpose.
Scope: the skills installed in this environment plus the upstream collections researched
in the OpenCode transfer bundle (session of 2026-12-18).

Scores: **A** = quality of the skill (clarity, depth, correctness), **B** = fit for JellySU
(Android/Kotlin manager, C/C++ kernel runtime, docs, release engineering, reversing).

Status: **installed** = in this project's skill set; **recommended** = available and worth
using here; **rejected** = do not load for this project (files may still exist on disk).

Star counts are a one-day snapshot (2026-12-18) and drift quickly; treat them as a hint.

## Meta / workflow

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| superpowers | obra/superpowers (MIT, 340k★) | 5 | 5 | Process backbone; brainstorm → plan → execute plus debug/verify is the best of it. | installed |
| agent-skills | addyosmani/agent-skills (MIT, 126k★) | 5 | 4 | Broad engineering lifecycle; our installed picks are the repo-relevant ones. | installed |
| anthropics/skills | anthropics/skills | 4 | 1 | Official and polished, but mostly creative or API-demo skills. | rejected |
| opencode-skills | malhashemi/opencode-skills (490★) | 3 | 2 | Thin loader for SKILL.md; the harness already loads skills natively. | rejected |
| ponytail | local | 4 | 5 | Smallest complete change; matches how this repo is maintained. | installed |
| maplesu-fork | ayyko-wewe/MapleSU (113★) | 5 | 5 | Project-specific pins, workflows and release traps; load before any build work. | installed |
| systematic-debugging | obra/superpowers | 5 | 5 | Root cause before fixes; the core discipline for this codebase. | installed |
| verification-before-completion | obra/superpowers | 5 | 5 | Evidence before any success claim; cheap and non-negotiable. | installed |
| using-git-worktrees | obra/superpowers | 4 | 3 | Safe isolated workspaces; worth the setup on a repo this size. | installed |
| planning-and-task-breakdown | addyosmani/agent-skills | 5 | 4 | Turns a spec into ordered, verifiable tasks. | installed |
| context-engineering | addyosmani/agent-skills | 4 | 4 | How to feed an agent the right files and rules; useful for AGENTS.md upkeep. | installed |
| requesting-code-review | obra/superpowers | 4 | 4 | Structured review request with a reviewer brief. | installed |
| receiving-code-review | obra/superpowers | 4 | 4 | Rigor when applying feedback instead of blind agreement. | installed |
| brainstorming | obra/superpowers | 4 | 4 | Pre-plan questioning; use for new features, not bug fixes. | recommended |
| writing-plans | obra/superpowers | 5 | 4 | Strong plan format with red/green tasks; pairs with executing-plans. | recommended |
| doubt-driven-development | addyosmani/agent-skills | 4 | 4 | Adversarial review of risky decisions; good on kernel and auth changes. | recommended |

## Styling / design

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| mobile-android-design | local | 5 | 4 | Material 3 + Compose patterns; the right design skill for the manager UI. | recommended |
| emil-design-eng | local | 4 | 3 | Taste and polish for interface details; useful when touching manager screens. | recommended |
| frontend-design | local | 4 | 2 | Web-oriented aesthetic direction; little transfers to Compose. | rejected |
| ui-styling | local | 4 | 2 | shadcn/Tailwind-centric; wrong stack here. | rejected |
| unslop-ui | local (unslop lineage) | 4 | 1 | Cleans AI-looking web copy and chrome; not for a native Android app. | rejected |
| huashu-design | alchaincyf/huashu-design | 4 | 1 | HTML mockups, slides and posters; no role in this repo. | rejected |
| logo-design | local | 4 | 2 | Brand-mark craft; the brand already exists in docs/BRAND.md. | rejected |
| canvas-design | anthropics/skills | 4 | 0 | Posters and art as PNG/PDF; zero fit. | rejected |

## Android / Kotlin

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| compose-screens-footguns | local | 5 | 5 | Screen-level Compose traps (insets, nav, gestures); read before UI work. | recommended |
| compose-visuals-footguns | local | 5 | 4 | Theme, animation and chart traps; read before visual changes. | recommended |
| data-layer-footguns | local | 5 | 5 | Room/DataStore/repository traps; read before queries or migrations. | recommended |
| kmp-architecture-footguns | local | 5 | 4 | Module, expect/actual and DI structure; matches this multi-module Kotlin repo. | recommended |
| state-and-background-footguns | local | 5 | 5 | StateFlow, job and WorkManager traps; matches the work-mode services. | recommended |
| remote-api-footguns | local | 4 | 4 | Ktor, parsing and retry traps; relevant to module and update downloads. | recommended |
| webview-footguns | local | 4 | 4 | WebView lifecycle and low-RAM traps; the module WebUI uses WebView. | recommended |
| desktop-and-build-footguns | local | 4 | 4 | R8, packaging, signing and CI release traps; relevant to release work. | recommended |
| auditing-compose-performance | local | 5 | 4 | Full measure → diagnose → fix → verify audit; for perf sprints, not daily edits. | recommended |
| footgun-scan | local | 4 | 4 | Scans a diff and routes hits to the right trap file. | recommended |

## Rust / kernel

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| linux-kernel-modules | local | 5 | 5 | Kbuild, parameters, /proc, sysfs, char devices and signing; core LKM work. | recommended |
| android-kernel-lkm | local | 5 | 5 | kprobe workflow from feasibility to packaging; core KO work. | recommended |
| cpp-expert | local | 4 | 5 | Modern C++ idioms; the runtime is C++20. | recommended |
| lua-expert | local | 3 | 2 | Lua/Luau depth; only module scripts touch Lua, so little to gain. | rejected |

## Reverse engineering

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| ghidra-rpc | local (Ghidra MCP) | 5 | 4 | Real Ghidra access for decompilation and xrefs; use when a binary needs reading. | recommended |
| java-decompile | local | 4 | 5 | Reads dependency class sources; handy for manager and APK analysis. | recommended |
| understand (+ chat, dashboard, diff, domain, explain, knowledge, onboard) | local | 4 | 3 | Interactive knowledge graph of a codebase; good onboarding, heavy on a big repo. | recommended |
| browser-testing-with-devtools | addyosmani/agent-skills | 4 | 1 | Needs a Chrome DevTools MCP this project does not configure. | rejected |

## Information structuring

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| documentation-and-adrs | addyosmani/agent-skills | 5 | 4 | ADRs and docs that track code drift; matches the docs/ culture here. | recommended |
| archify | local | 5 | 4 | Standalone HTML architecture, workflow and sequence diagrams. | recommended |
| archify-pr | local | 4 | 3 | PR/merge-request explainer diagrams; only when a PR is complex. | recommended |
| pretty-mermaid | imxv/Pretty-mermaid-skills | 4 | 4 | Themed Mermaid rendering for docs and terminals. | recommended |
| obsidian-markdown | local | 4 | 3 | Obsidian syntax; only if notes move into a vault. | recommended |
| documentation | local | 4 | 4 | Diátaxis structure; good for reorganizing this docs tree. | recommended |
| simplify-codebase | local | 5 | 4 | Evidence-backed removal of accidental complexity; strong for this fork. | recommended |
| writing-skills | obra/superpowers | 4 | 4 | How to write skills that survive review; relevant when extending this file. | recommended |

## Subagents

| Skill | Source repo | A | B | Verdict | Status |
|---|---|---|---|---|---|
| dispatching-parallel-agents | obra/superpowers | 4 | 4 | When 2+ independent tasks run without shared state. | recommended |
| subagent-driven-development | obra/superpowers | 4 | 4 | Executes a plan task-by-task in subagents. | recommended |
| executing-plans | obra/superpowers | 5 | 4 | Inline execution of a written plan; already part of the workflow. | recommended |
| finishing-a-development-branch | obra/superpowers | 4 | 3 | Merge/PR/cleanup decision at the end of a branch. | recommended |
| diagnosing-superpowers | obra/superpowers | 3 | 2 | Debugging a misbehaving superpowers session; rarely needed here. | rejected |

## How to choose

- Need a process (what next?) → superpowers: brainstorming → writing-plans → executing-plans.
- Stuck on a bug → systematic-debugging, then the matching footgun skill.
- About to claim done → verification-before-completion.
- Touching Android/Kotlin → the relevant *-footguns skill before editing; footgun-scan on the diff.
- Touching the kernel/LKM → linux-kernel-modules or android-kernel-lkm; add doubt-driven-development for risky calls.
- Reading binaries → ghidra-rpc or java-decompile.
- Writing docs → documentation-and-adrs, pretty-mermaid, archify when a diagram earns its place.
- Splitting work → dispatching-parallel-agents only for truly independent tasks.
- Pins, workflows or releases → maplesu-fork first.
- Everything else → ponytail decides whether it needs to exist at all.
