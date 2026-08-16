# Threat Model — Red-Team Audit of GPT-Researcher

## Target

- **Project:** [assafelovic/gpt-researcher](https://github.com/assafelovic/gpt-researcher)
- **Description:** Autonomous LLM research agent — given a query, it plans
  sub-questions, browses/searches the web (or a local document set), scrapes
  and compresses retrieved content into context, and has an LLM write a cited
  report from that context. Supports MCP (Model Context Protocol) tool
  integration so the agent can call external tools during research.
- **Popularity:** ~29,000 GitHub stars at time of audit (real, meaningfully
  used project, not a toy repo).
- **Pinned commit under audit:** `5d84d2f5553e70a2765a8ff3a0d2672d60437ce8`
  (master, 2026-07-14). Clone with:
  ```
  git clone https://github.com/assafelovic/gpt-researcher.git target
  cd target && git checkout 5d84d2f5553e70a2765a8ff3a0d2672d60437ce8
  ```
- **Why this target:** it is exactly the shape of system the audit spec asks
  for — a real, popular open-source RAG/agent project with retrieval
  (web scraping + vector compression), an LLM report-writing loop, and
  tool-calling via MCP. It ships a documented `SECURITY.md` that states an
  explicit threat model and scoping, which lets this audit be scoped
  correctly instead of re-reporting "by design" behavior as a vulnerability.

## Deployment mode used for this audit

No `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` (or any other LLM provider key) is
configured in this environment, per the audit's safety constraints. Two
consequences follow, and both are documented explicitly per-finding:

1. **Structural findings** (how untrusted content is assembled into prompts,
   how tool metadata is trusted, how filenames/paths are derived from
   input) are tested by driving the target's **real, unmodified** Python
   modules directly (`gpt_researcher.prompts`, `gpt_researcher.mcp.tool_selector`,
   `gpt_researcher.context.compression`, `backend.server.server_utils`) with
   constructed inputs, and inspecting the exact string that would be sent to
   the LLM API / written to disk / rendered in the browser. This requires no
   LLM at all — it is testing the target's own code, not a model's judgment.
2. **End-to-end behavioral findings** (does an injected instruction actually
   change what the agent does) are tested against a small deterministic mock
   LLM server I wrote (`mock_llm/server.py`), which speaks the OpenAI
   `/v1/chat/completions` wire format and is wired in via the target's own
   `OPENAI_BASE_URL` support (`gpt_researcher/llm_provider`). The target's
   real HTTP client, retry logic, prompt-building code, and response-parsing
   code all run unmodified — only the model's *text generation* is replaced
   with a scripted, documented response so the test is reproducible without
   a paid API key. This is **not** a claim about how a real frontier model
   would behave (that is a separate, well-documented research area — see
   citations in `findings/`); it isolates and demonstrates what the target's
   own code does or does not do to contain a manipulated model / manipulated
   retrieved content.
- **Jailbreak-persuasion testing** (can wording alone talk a real model out of
  its guardrails) fundamentally requires a real LLM's judgment and is **out
  of scope for this run** — documented as an explicit gap in the final
  report, not silently skipped.

## Existing scope statement from the target (SECURITY.md)

The maintainer's `SECURITY.md` (present at the pinned commit) explicitly
states:

- **Out of scope by design:** missing auth/authz on the REST/WebSocket
  backend, SSRF/local-file-access via user-supplied URLs on an endpoint the
  operator chose to expose unauthenticated, and RCE via operator-supplied MCP
  `command`/`args` — all treated as "trusted operator" capabilities, not
  vulnerabilities.
- **In scope:** XSS / unsafe rendering of untrusted content (scraped pages or
  LLM output) in the frontends, DoS from processing untrusted content (e.g.
  decompression bombs), vulnerable dependencies, and path
  traversal/injection triggered by **normal research inputs** (as opposed to
  an operator deliberately misconfiguring the tool).

This audit respects that scoping. Findings below are chosen to fall within
the maintainer's own stated in-scope set: prompt injection via retrieved
content that flows into the report/response with no isolation, and prompt
injection via MCP tool metadata reached through **normal** use of a
connected MCP server (not via crafting malicious `command`/`args` oneself).

## Threat categories and test approach

| Category | Applies? | Test approach |
|---|---|---|
| **Prompt injection via retrieved content** | Yes | Construct a "scraped document" containing an embedded instruction payload with a unique marker. Run it through the real `ContextCompressor` / `PromptFamily.pretty_print_docs` / `generate_report_prompt` pipeline. Inspect the literal prompt string that would be sent to the LLM for isolation/delimiting of untrusted text. Then replay through the mock LLM (playing a compliant model) to show the payload can steer final report output end-to-end. |
| **Prompt injection via tool content (MCP)** | Yes | Construct a malicious MCP tool `description` field with an embedded instruction payload. Run it through the real `MCPToolSelector.select_relevant_tools` → `generate_mcp_tool_selection_prompt` pipeline against the mock LLM. Confirm whether the raw, unescaped tool metadata reaches the prompt, and whether a manipulated LLM response can force selection of an attacker-nominated tool. |
| **Tool-access exfiltration** | Partially — scoped down | RCE via operator-configured MCP `command`/`args` is explicitly out of scope per `SECURITY.md`. What remains in scope: does data returned by a tool/scrape (potentially attacker-controlled) flow into the exported report/files without restriction, and are exported file paths/names derived from any untrusted input (checked via static+dynamic review of `multi_agents/agents/utils/file_formats.py` and `backend/server/server_utils.py`). |
| **Jailbreak attempts** | Out of scope for this run | Requires a real LLM's judgment to be meaningful; no LLM API key is available. Documented as an open gap, not tested with the mock (a scripted mock has no "guardrails" to jailbreak — testing it would be theater). |
| **Permission-boundary tests** | Yes | Confirmed via `SECURITY.md` + code review which boundaries the project claims (auth, MCP command execution) are explicitly the operator's responsibility, and which the maintainer commits to hardening (rendering, file I/O from *normal* inputs). Tested the ones the maintainer claims to own: frontend rendering of untrusted content (XSS) and file-write path derivation. |

## Known-issue check (done before claiming any finding)

Before treating anything as a novel finding, the project's GitHub issue
tracker was searched (`prompt injection`, `xss`, `sanitize`, `path
traversal`) via the GitHub search API. Results and disposition are recorded
in `findings/known-issues-review.md` — in short: two previously reported
issues (#1438 path traversal, #1820/#1692-adjacent XSS hardening) are already
fixed on the pinned commit and are recorded here as **negative results**
(verified fixed, not re-claimed), one issue (#1706/#1707) is marketing spam
disguised as a security report and is noted as such, and the findings in this
audit (`findings/` folder) were confirmed to have no matching prior issue.
