# Build Audit — 2026-07-05

> **Stale (checked 2026-11-24).** This is a July snapshot covering four repos, three of which are outside this repository (Torq.io-Hyper-Automation, purview-manager, IntuneBaseline). Its CI findings (`package-lock.json`, `@types/supertest`, the dotnet test project) have not been re-verified against the current tree. Current state: `memory.md` and `docs/plans/premortem-2026-11.md`.

Consolidated build audit across four repositories: **Basyrix-Decision-Engine**, **Torq.io-Hyper-Automation**, **purview-manager**, **IntuneBaseline**. Report-only: every result below comes from an actually-executed command; nothing was fixed.

Environment: Linux container, Node 22.22.2 (CI targets Node 20), Python 3.11 (CI targets 3.12), .NET SDK 8.0.422 (installed for this audit — not pre-provisioned).

## Executive summary

| Repo | Verdict |
|---|---|
| Basyrix-Decision-Engine | **2 of 3 CI jobs would fail.** node-api: `npm ci` impossible (no lockfile) and `tsc` build fails; dotnet-api: build fails (test project won't compile). python-api is fully green. This explains why CI is disabled. |
| Torq.io-Hyper-Automation | All YAML/JSON parses, but the workflow exists in **4 divergent copies**, and real named-employee email addresses are hardcoded in 10 files. |
| purview-manager | **`pip install -r requirements.txt` can never succeed** — two version pins reference package versions that were never published to PyPI. Code itself compiles cleanly. |
| IntuneBaseline | Healthy. All 114 policy JSON files are valid; 93 are UTF-16-with-BOM (export-tool format), which is worth knowing before piping them through UTF-8-only tooling. |

---

## 1. Basyrix-Decision-Engine

### 1.1 node-api (Express + TypeScript)

| Command | Result |
|---|---|
| `npm ci` | **FAIL** — no `package-lock.json` in the repo; `npm ci` requires one. This is the first step of the CI `node-api` job, so CI fails immediately. |
| `npm install` | OK (resolves fresh), with 5 vulnerabilities reported (below). |
| `npm run build` (`tsc -p tsconfig.json`) | **FAIL** — `test/health.test.ts(1,21): error TS7016: Could not find a declaration file for module 'supertest'`. `supertest` is a devDependency but `@types/supertest` is not. |
| `npm test` (vitest) | **PASS** — 1 test file, 1 test (vitest transpiles without type-checking, so it doesn't hit the TS7016 error). |

`npm audit` (all in devDependencies, none shipped at runtime):

- `vitest` — **critical** (via `@vitest/mocker`)
- `vite` — **high** (path traversal in optimized-deps `.map` handling)
- `esbuild`, `@vitest/mocker`, `vite-node` — moderate

### 1.2 python-api (FastAPI)

| Command | Result |
|---|---|
| `pip install -r requirements.txt` (venv, Python 3.11) | **PASS** |
| `pytest` | **PASS** — 1 test |

Note: CI pins Python 3.12; this run used 3.11. No 3.12-specific syntax is present, so the result should carry over.

### 1.3 dotnet-api (.NET 8 Minimal API)

| Command | Result |
|---|---|
| `dotnet restore` | **PASS** — both projects restore |
| `dotnet build --no-restore` | **FAIL** — 4 × CS0246 in `Basyrix.DecisionEngine.Api.Tests/HealthTests.cs`: `Fact`, `FactAttribute`, `IClassFixture<>`, and `Task` not found |
| `dotnet test` | Cannot run — no test assembly is produced |

Root cause (two independent omissions in the test project):
1. `HealthTests.cs` never declares `using Xunit;` — so `[Fact]` and `IClassFixture<>` don't resolve even though the xunit package is referenced.
2. `Basyrix.DecisionEngine.Api.Tests.csproj` lacks `<ImplicitUsings>enable</ImplicitUsings>` (the Api project has it) — so `Task` needs an explicit `using System.Threading.Tasks;` it doesn't have.

The test itself (GET `/health` → 200 + JSON assertions) is otherwise sound.

### 1.4 CI workflow

`.github/workflows/ci.yml.disabled` runs `npm ci` → `npm run build` → `npm test` / `pip install` + `pytest` / `dotnet restore` + `build` + `test`. Against the current tree: **node-api job fails at `npm ci`; dotnet-api job fails at `build`; only python-api goes green.** Disabling it (commit `c31ede9`) was consistent with reality. To re-enable, the blockers are: commit a `package-lock.json`, add `@types/supertest`, add `using Xunit;` (and either `<ImplicitUsings>` or an explicit `using System.Threading.Tasks;`) to the test project.

### 1.5 Static assets (website/, app/, builder/)

- Both `website/index.html` and `app/index.html` parse cleanly.
- `app/index.html` loads `https://unpkg.com/lucide@latest/dist/umd/lucide.js` — an **unpinned** third-party CDN script. `@latest` means every page load pulls whatever unpkg serves that day: a supply-chain and breakage risk for a governance product's own app. Both pages also load Google Fonts (README's "self-contained" claim for the website is true of scripts, not of fonts).
- Header-hardening asymmetry: `website/_headers` sets a full CSP, HSTS, COOP, and Permissions-Policy; `app/_headers` sets only three basic headers — **no CSP** on the app that executes the CDN script. (The website's CSP would in fact block an unpkg script; the app avoids that only by having no CSP at all.)
- `builder/DecisionEngineBuilder.jsx` imports `react` and `lucide-react`, but no package.json, bundler, or HTML references it anywhere in the repo. It is a reference artifact that cannot be run as-is — consistent with how the spec describes it, but worth labeling in the README so it isn't mistaken for part of a build.

### 1.6 Documentation drift

The spec/policy docs cross-reference **9 filenames that don't exist in the repo** (15 references total), e.g. `decision-engine-dsl-v0.md` (4×), `basyrix-decision-engine-dsl-v0.md` (3×), `policy-as-code-v0.md`, `basyrix-fabric-v0-spec.md`, `backbone-v0-spec.md`, `decision-engine-builder.jsx`. The actual files are `spec/01-fabric-backbone.md`, `spec/02-workflow-dsl.md`, `policy/policy-as-code.md`, `policy/compliance-as-code.md`, `builder/DecisionEngineBuilder.jsx`. The master architecture's "Where it's defined" table and "What's built" table point almost entirely at the pre-rename names.

Otherwise the README's Status section is honest about scope: the services are explicitly a "polyglot starter" (each is a single `/health` endpoint — no DSL compiler, gate evaluation, or policy resolution exists in code; those live only in the spec and the in-browser prototypes).

---

## 2. Torq.io-Hyper-Automation

**What it is:** Torq SOC end-of-day report automation — workflow YAML, email templates, build guide, knowledge base. Nothing compiles; the audit is validation + consistency.

| Check | Result |
|---|---|
| YAML parse (4 workflow files incl. `.bak`) | **PASS** — all valid |
| JSON parse (4 config/example files) | **PASS** — all valid |
| Hardcoded secrets/tokens scan | None found |

Findings:

1. **Four divergent copies of the workflow.** `SOC_EOD_Report_Workflow.yaml` exists at the root (23 KB), in `codex/soc-eod-report/` (14 KB), in `copilot/` (39 KB), plus root `SOC_EOD_Report_Workflow.yaml.bak_cases_update` (21 KB). All four differ substantially from each other (534–995 diff lines vs the root copy). There is no indication of which is canonical. Anyone importing "the" workflow into Torq has a 1-in-3 guess, and the `.bak` file is editor debris that shouldn't be committed.
2. **Real employee PII committed.** Named-individual corporate email addresses appear in 10 files — including files explicitly named `*.example.json` (`eod_recipients.example.json`, `workspace_variables.example.json`), whose whole purpose is to hold placeholder values. Real recipients also appear in the workflow YAMLs, the build guide, and captured `.eml` reference fragments under `codex/soc-eod-report/reference/`.
3. Hygiene: `notes/`, `progress/`, `questions/` each contain only a placeholder README.

---

## 3. purview-manager

**What it is:** a small Python CLI (4 modules) to provision and manage a Microsoft Purview account.

| Check | Result |
|---|---|
| `pip install -r requirements.txt` (venv, Python 3.11) | **FAIL** — unsatisfiable pins (below) |
| `python -m py_compile` on all 4 modules | **PASS** |
| `import main` smoke test | Fails only because dependencies never installed |
| `.env.example` coverage | **PASS** — all 12 env vars the code reads (`os.environ[...]`) are documented in `.env.example`, no extras, no gaps |
| Hardcoded secrets scan | None found |

The blocker — two requirements pin versions that **were never published to PyPI**:

| Requirement | Published versions | Satisfiable? |
|---|---|---|
| `azure-purview-scanning>=1.0.0b3` | 1.0.0b1, 1.0.0b2 | **No** |
| `azure-purview-administration>=1.0.0b3` | 1.0.0b1 only | **No** |
| `azure-purview-catalog>=1.0.0b4` | up to 1.0.0b4 | Yes |

Because pip resolves all-or-nothing, the README's Quick Start step 1 fails on any machine. (These `azure-purview-*` data-plane SDKs are frozen betas — Microsoft has since shifted Purview data-plane work elsewhere — so the fix is to lower the two pins, e.g. `>=1.0.0b2` and `>=1.0.0b1`, not to wait for new releases.)

Also noted: no tests, no CI, no lockfile/pinned-transitive strategy.

---

## 4. IntuneBaseline

**What it is:** a fork of SkipToTheEndpoint/OpenIntuneBaseline — Intune policy JSON exports for WINDOWS (v3.x), MACOS (v1.0), WINDOWS365 (v1.0), BYOD, plus docs and two PowerShell scripts. Nothing builds; the audit is data validation. (Upstream-drift comparison was out of scope — the upstream repo isn't accessible in this session.)

| Check | Result |
|---|---|
| JSON validity, all 114 policy files | **PASS — 0 invalid** once encoding is respected: 93 files are UTF-16 with BOM, 21 are UTF-8 |
| Naming/version consistency | Consistent with OIB conventions (`Win - OIB - <area> - <D/U> - <name> - vX.Y`); per-policy versions v3.0–v3.7 reflect upstream's per-policy release cadence, not defects |

Findings:

1. **Mixed encodings are real but benign-until-they-aren't.** The 93 UTF-16 files are what the IntuneManagement export tool produces, and Intune re-imports them fine — but any UTF-8-only pipeline (jq, Python `json.load` without encoding detection, most linters, GitHub code search) will report them as corrupt, exactly as this audit's first naive pass did.
2. **The encoding-normalization rule in `.gitattributes` matches nothing.** It targets `/**/NativeImport/*.json`, but no `NativeImport` directory exists — files live under `*/IntuneManagement/<Category>/`. So the intended `working-tree-encoding=UTF-8` normalization never applies. Fixing the pattern (or re-exporting as UTF-8) would eliminate the mixed-encoding state.

---

## Recommended next steps (not applied — report-only scope)

Ordered by leverage:

1. **Basyrix / unbreak CI (3 small changes, then re-enable the workflow):** commit `package-lock.json` in `services/node-api`; add `@types/supertest` to devDependencies; add `using Xunit;` + `<ImplicitUsings>enable</ImplicitUsings>` to the dotnet test project. Bump vitest/vite while touching the lockfile to clear the critical/high advisories.
2. **Torq / pick a canonical workflow:** keep one `SOC_EOD_Report_Workflow.yaml`, delete or clearly archive the other three (and the `.bak`), and scrub the real corporate addresses — at minimum out of the `*.example.json` files and reference `.eml` fragments.
3. **purview-manager / make it installable:** lower the two unsatisfiable pins (`azure-purview-scanning>=1.0.0b2`, `azure-purview-administration>=1.0.0b1`).
4. **Basyrix / pin the app's CDN script** (`lucide@<version>` or vendor the file) and give `app/_headers` the same CSP treatment as `website/_headers`.
5. **Basyrix / fix spec filename drift:** update the 15 stale cross-references in `spec/` and `policy/` to the current file names.
6. **IntuneBaseline / fix the `.gitattributes` pattern** so the UTF-8 normalization actually applies (or accept UTF-16 deliberately and document it).
