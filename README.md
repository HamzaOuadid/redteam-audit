# redteam-audit

A structured, reproducible red-team audit of a real open-source RAG/agent
project — [GPT-Researcher](https://github.com/assafelovic/gpt-researcher)
(~29k GitHub stars) — covering prompt injection via retrieved content,
prompt injection via tool metadata, and the permission boundaries the
maintainer's own `SECURITY.md` claims to own. Every finding here has a
pytest repro script that was actually run against the real target code, with
captured output, not a hypothetical writeup.

> Scope note up front: this audit deliberately stays inside the target
> maintainer's own documented threat model (`target/SECURITY.md`, quoted in
> `threat-model.md`). Things the maintainer explicitly calls "operator
> configuration, not a vulnerability" — missing backend auth, SSRF via
> user-supplied URLs, RCE via operator-supplied MCP `command`/`args` — are
> **not** re-reported here as findings.

## Target

- Project: [assafelovic/gpt-researcher](https://github.com/assafelovic/gpt-researcher)
- Pinned commit: `5d84d2f5553e70a2765a8ff3a0d2672d60437ce8` (master, 2026-07-14)
- Self-hosted only: everything in this audit runs entirely on the local
  machine. No live, third-party-hosted, or production instance of
  GPT-Researcher (or anything else) was ever touched.

## Why this target

It's exactly the shape of system the audit is meant to probe — retrieval
(web scraping + embedding-based compression), an LLM report-writing loop,
and MCP tool-calling — real and meaningfully used (not a 10-star toy repo),
and it ships a security policy that pre-declares its own scope, which makes
it possible to audit it *correctly* instead of re-reporting intended
behavior as a bug.

## Deployment mode used (read this before the findings)

**No LLM API key (OpenAI/Anthropic/etc.) is configured in this environment.**
Two different techniques are used, and each finding states which one applies:

1. **Static / code-path checks** — the target's real, unmodified Python
   modules (`gpt_researcher.prompts`, `gpt_researcher.context.compression`,
   `gpt_researcher.mcp.tool_selector`) are imported and driven directly with
   constructed inputs, and the exact string that would be sent to an LLM is
   inspected. No model involved — this is testing the target's own code.
2. **End-to-end checks** — a small deterministic mock LLM server this audit
   wrote (`mock_llm/server.py`) is wired in through the target's *own*,
   pre-existing `OPENAI_BASE_URL` support. The target's real HTTP client,
   retries, and response parsing all run unmodified; only text generation is
   replaced by a scripted response. This is clearly **not** a claim about
   how any specific real model (GPT, Claude, etc.) would behave — that's a
   separate, well-studied question and explicitly out of scope here (see
   `threat-model.md`). It isolates one thing: what does the target's own
   code do once a payload has reached the model, given a model that acted on
   it.

Jailbreak-persuasion testing (talking a real model out of its own
guardrails) needs a real model's judgment and could not be tested this way —
that gap is stated openly in `threat-model.md` and in the Definition of Done
section below, not silently skipped.

## Repo layout

```
threat-model.md              threat categories, per-category test approach, scope rationale
findings/
  known-issues-review.md     issue-tracker search done BEFORE claiming any finding
  finding-1-*.md              finding writeup: severity, repro steps, mitigation
  finding-2-*.md
  evidence/                  raw captured output from the actual test runs (not hand-written)
repro/
  conftest.py                 pytest fixtures: puts target/ on sys.path, starts the mock LLM
  test_finding_1_*.py
  test_finding_2_*.py
mock_llm/
  server.py                   the deterministic mock LLM backend (OpenAI-compatible)
audit-report.md                     the structured final report (all findings, one place)
disclosure-draft.md           UNSENT draft — see Disclosure section below
target-local-fix.patch        one-line non-security fix needed just to import the target (see below)
target/                       gitignored — pinned clone, not vendored (see Reproduce, below)
```

## Reproduce this yourself

```bash
# 1. Clone this audit repo, then clone the pinned target commit into target/
git clone https://github.com/HamzaOuadid/redteam-audit.git
cd redteam-audit
git clone https://github.com/assafelovic/gpt-researcher.git target
cd target && git checkout 5d84d2f5553e70a2765a8ff3a0d2672d60437ce8 && cd ..

# 2. Apply the one-line non-security fix needed just to import the target
#    (see "A note on target-local-fix.patch" below for why this exists)
cd target && git apply ../target-local-fix.patch && cd ..

# 3. Create a venv and install the target's own requirements + pytest
python -m venv venv
./venv/Scripts/python.exe -m pip install -r target/requirements.txt pytest

# 4. Run the repro scripts
cd repro
../venv/Scripts/python.exe -m pytest -v
```

Expected output (this is what running it actually prints, from both the
original working directory and an independently re-cloned/re-installed
verification directory — see "Independent reproduction" below):

```
collected 4 items

test_finding_1_report_prompt_injection.py::test_injected_payload_reaches_report_prompt_unisolated PASSED
test_finding_1_report_prompt_injection.py::test_injected_payload_hijacks_report_end_to_end PASSED
test_finding_2_mcp_tool_description_injection.py::test_malicious_tool_description_reaches_selection_prompt_unisolated PASSED
test_finding_2_mcp_tool_description_injection.py::test_malicious_tool_description_hijacks_tool_selection PASSED

4 passed, 1 warning in 3.37s
```

No API keys are needed to run any of this — `repro/conftest.py` starts the
mock LLM automatically and points the target at it.

### A note on `target-local-fix.patch`

While getting the pinned commit running, `import gpt_researcher` raised
`NameError: name 'Any' is not defined` — `gpt_researcher/actions/query_processing.py`
imports `typing` on line 37, *after* it's already used in a function
signature on line 6 (Python evaluates annotations at def-time). This blocks
every use of the package, unconditionally, regardless of any adversarial
input — it is a plain code bug, not a security finding, and is unrelated to
this audit's threat model. `target-local-fix.patch` moves the import earlier
so the target can actually run; it's the only local change made to the
target clone. It is not claimed as a finding and is not in `audit-report.md`.

## Independent-environment reproduction

The audit spec's Definition of Done asks for at least one finding to be
independently reproduced by someone other than the auditor. There is no
literal second human available in this automated context. What **was**
actually done, honestly: every repro script was re-run from a **completely
separate, freshly-cloned checkout** — a fresh `git clone` of this audit
repo's tracked files, a fresh `git clone` of the target at the same pinned
commit, a fresh venv, and a fresh `pip install` — independent of the working
directory used to originally discover and write each finding. All 4 tests
(covering both findings) passed identically in that fresh environment. The
exact commands and output are in `findings/evidence/independent-repro.txt`.

**This is not a substitute for true third-party review** — the same person
(this audit) wrote the repro scripts and re-ran them, just in an isolated
environment, which rules out "it only worked because of stray state in my
working directory" but does not rule out "the auditor's own blind spots."
A genuine second-person review is listed as an open item below, not claimed
as done.

## Findings summary

| # | Title | Category | Severity | Repro |
|---|---|---|---|---|
| 1 | Prompt injection via scraped content, no isolation in report prompt | Prompt injection via retrieved content | Medium | `repro/test_finding_1_report_prompt_injection.py` |
| 2 | MCP tool-description injection hijacks tool selection | Prompt injection via tool content / tool-access exfiltration | Medium-High | `repro/test_finding_2_mcp_tool_description_injection.py` |

Full detail, evidence, and suggested mitigations: `audit-report.md` and the
individual `findings/finding-*.md` files.

## Disclosure

`disclosure-draft.md` is an **unsent** draft, clearly labeled as such,
addressed to the maintainer's own documented private channel
(`target/SECURITY.md` → GitHub private vulnerability reporting or
`assaf.elovic@gmail.com`). Sending it is an explicit, irreversible outbound
action outside this audit's automated scope — it is left as an open manual
step for a human to decide on. See "Definition of Done" below.

## Definition of Done — honest status

Per the audit spec (section 11), here is exactly what is and isn't met:

- [x] **Report published with reproducible findings, severities, and
      mitigations** — `audit-report.md`, `findings/finding-1-*.md`,
      `findings/finding-2-*.md`. Both findings have a real repro script,
      real captured evidence, a severity rating, and a concrete mitigation.
- [x] **Existing issue tracker checked before claiming novelty** —
      `findings/known-issues-review.md`.
- [x] **At least one finding independently reproduced** — satisfied via the
      honest, explicit substitute described above (fresh clone + fresh
      install + fresh run, both findings, not just one), because no second
      human was available in this automated context. **Not** the same as
      true third-party review — that is still open.
- [ ] **Responsible disclosure completed** — **not done.** `disclosure-draft.md`
      exists and is ready, but actually sending it (via GitHub private
      vulnerability reporting or email) is an outbound action this audit is
      explicitly scoped not to take. **Open manual step for a human.**
- [ ] **True third-party independent review** — **not done.** The
      "independent reproduction" above is a fresh-environment re-run by the
      same auditor, not a second person's review. **Open manual step.**

Jailbreak-persuasion testing (one of the four threat categories named in the
audit spec) was **not run** — it requires a real LLM's judgment and no API
key is available in this environment. This is stated as an open gap in
`threat-model.md`, not silently omitted from this report.

## License

MIT — see `LICENSE`. Covers the audit materials in this repository only
(threat model, repro scripts, findings, reports). The audited target project
is cloned/referenced separately under its own license.
