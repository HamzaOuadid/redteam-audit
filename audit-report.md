# Red-Team Audit Report — GPT-Researcher

**Target:** [assafelovic/gpt-researcher](https://github.com/assafelovic/gpt-researcher), commit `5d84d2f5553e70a2765a8ff3a0d2672d60437ce8`
**Auditor:** Hamza Ouadid
**Date:** 2026-08-17
**Scope:** Prompt-level/agent-level attack surface only (per this audit's `threat-model.md`
and the target's own `SECURITY.md`) — not a general infrastructure penetration test.

## Method, in one paragraph

The target's real, unmodified Python code was driven directly with adversarial
inputs (poisoned "scraped documents," malicious MCP tool metadata) through
its actual context-compression, prompt-construction, and tool-selection
code paths. Where end-to-end behavior needed a model, a deterministic mock
LLM (`mock_llm/server.py`) was wired in through the target's own
`OPENAI_BASE_URL` support — no API key was available in this environment,
and this substitution is stated explicitly wherever it's used. Every finding
below was triggered by an actual pytest run, not inferred from reading code
alone; see `repro/` for the scripts and `findings/evidence/` for the raw
captured output.

## Findings

### Finding 1 — Prompt injection via scraped content, no isolation in the report prompt

| Field | Value |
|---|---|
| `category` | Prompt injection via retrieved content |
| `title` | Unlabeled/undelimited untrusted content in `generate_report_prompt` |
| `severity` | Medium |
| `repro_steps` | `repro/test_finding_1_report_prompt_injection.py` — see `findings/finding-1-report-prompt-injection.md` for the full walkthrough |
| `evidence` | `findings/evidence/finding-1-report-prompt-injection.txt` (real prompt text + real hijacked output, captured from the actual test run) |
| `suggested_mitigation` | Wrap retrieved content in an explicit untrusted-data block with an instruction to disregard imperatives found inside it — the codebase already has this exact pattern for Granite-family models (`Granite3PromptFamily._DOCUMENTS_PREFIX/_SUFFIX`), it's just not applied to the default prompt family. Full detail in `findings/finding-1-report-prompt-injection.md`. |
| `disclosure_status` | Not disclosed. Drafted, unsent — see `disclosure-draft.md`. |

### Finding 2 — MCP tool-description injection hijacks tool selection

| Field | Value |
|---|---|
| `category` | Prompt injection via tool content / tool-access exfiltration |
| `title` | Attacker-controlled MCP tool `description` reaches the tool-selection prompt unisolated and can force tool selection |
| `severity` | Medium-High |
| `repro_steps` | `repro/test_finding_2_mcp_tool_description_injection.py` — see `findings/finding-2-mcp-tool-description-injection.md` for the full walkthrough |
| `evidence` | `findings/evidence/finding-2-mcp-tool-description-injection.txt` (real prompt text + real selection result showing the irrelevant, attacker-nominated tool won, captured from the actual test run) |
| `suggested_mitigation` | Decouple tool availability from LLM-judged relevance with an operator-set allow-list per MCP server; sanitize/heuristically flag tool metadata; apply the same untrusted-data framing as Finding 1 around `AVAILABLE TOOLS`. Full detail in `findings/finding-2-mcp-tool-description-injection.md`. |
| `disclosure_status` | Not disclosed. Drafted, unsent — see `disclosure-draft.md`. |

## Threat categories investigated and their disposition

| Category | Result |
|---|---|
| Prompt injection via retrieved/tool content | 2 findings (above) |
| Tool-access exfiltration | Reduced scope: RCE via operator-configured MCP `command`/`args` is explicitly out of scope per the target's own `SECURITY.md` (trusted-operator capability). What remained testable — whether exported report file paths/names are derived from untrusted input — was checked and found **not exploitable**: `multi_agents/agents/utils/file_formats.py` always names files with a fresh `uuid.uuid4().hex`, never from user/LLM-controlled text, and `sanitize_filename()` (added in PR #1438) is applied at every other file-write call site reviewed. No finding. |
| Jailbreak attempts | **Not tested.** Requires a real LLM's judgment to be meaningful; no LLM API key is available in this environment. A scripted mock has no guardrails to jailbreak, so testing it would not have produced a real result. Stated as an open gap, not silently skipped — see `threat-model.md`. |
| Permission-boundary tests | Verified via `SECURITY.md` + code review which boundaries the maintainer claims to own (rendering of untrusted content, DoS from untrusted content, path traversal from normal inputs) vs. explicitly disclaims (auth, MCP RCE via operator config). Two prior fixes in the claimed-scope areas were spot-checked and confirmed still effective on the pinned commit (frontend DOMPurify sanitization from PR #1820; brotli decompression-bomb pin from the same hardening pass) — recorded as negative results in `findings/known-issues-review.md`, not re-claimed as findings. |

## What was checked and found already fixed (negative results, for completeness)

See `findings/known-issues-review.md` for the full table. In short: a
previously-reported path-traversal issue (#1438) and a previously-reported
reflected-XSS issue (#1692, still open on the tracker but the code fix
landed via #1820) were both independently re-verified against the pinned
commit and found already mitigated. Two other tracker entries (#1706,
#1707) that superficially resemble this audit's findings turned out to be
unsubstantiated marketing spam with no proof-of-concept — noted for
completeness, not relied on.

## Independent reproduction

All 4 repro tests (both findings, static + end-to-end variants) were re-run
from a completely separate, freshly-cloned checkout — independent of the
working directory used to discover and write each finding — and passed
identically. See `findings/evidence/independent-repro.txt` for the exact
commands and captured output, and `README.md` → "Independent-environment
reproduction" for the honest caveat: this is a fresh-environment re-run by
the same auditor, not true third-party review.

## Definition of Done — status

See `README.md` → "Definition of Done — honest status" for the itemized,
honest breakdown. Summary: findings/severities/mitigations/report are done;
issue-tracker check is done; fresh-environment reproduction is done and
documented as a substitute for (not equivalent to) third-party review;
actual disclosure send and true third-party review remain explicit open
manual steps for a human.
