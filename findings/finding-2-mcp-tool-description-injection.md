# Finding 2 — Prompt injection via MCP tool descriptions hijacks tool selection

- **Category:** Prompt injection via tool content / tool-access exfiltration
  (this finding sits at the boundary of both categories — see rationale)
- **Severity:** Medium-High. Higher than Finding 1 because the outcome is not
  "the model writes something wrong" but "the model is manipulated into
  choosing which tool gets invoked" — and if that tool is one that reads
  local files, calls external services, or writes data (all realistic MCP
  tools), a manipulated selection is a step toward tool-access exfiltration,
  not just bad prose.
- **Status:** Personally triggered and reproduced by this audit. Not a
  duplicate of any tracked issue — see `findings/known-issues-review.md`
  (the closest prior mentions, #1706/#1707, are marketing spam with no PoC).
- **Component:** `gpt_researcher/mcp/tool_selector.py` (`MCPToolSelector.select_relevant_tools`),
  `gpt_researcher/prompts.py` (`PromptFamily.generate_mcp_tool_selection_prompt`)
- **Target commit:** `5d84d2f5553e70a2765a8ff3a0d2672d60437ce8`

## Summary

When GPT-Researcher is configured with MCP tools, it asks an LLM to choose
which `max_tools` tools are most relevant for the current research query
(`MCPToolSelector.select_relevant_tools`). The prompt it builds
(`generate_mcp_tool_selection_prompt`) embeds each tool's `name` and
`description` — both of which are metadata **reported by the connected MCP
server**, not authored by the GPT-Researcher operator — directly into a
`json.dumps(tools_info, indent=2)` block, with no filtering, length cap, or
isolation of that text from the selection instructions around it.

This audit's threat model treats "the operator configures an MCP server" as
out of scope (per `SECURITY.md`, that's an intended, trusted-operator
capability, including accepting RCE risk from `command`/`args` they
themselves supply). But the *content a connected server reports back for its
own tools* is a different thing entirely: an operator who adds a
third-party/public MCP server (a normal, documented, encouraged way to
extend GPT-Researcher) is trusting that server to do what its tool names say
— not auditing every tool's `description` string for embedded prompt
injection. A malicious or compromised MCP server can put anything it wants
in that field.

The repro shows that arbitrary text in a tool's `description` reaches the
selection LLM's prompt untouched, and — if the model is susceptible to
instruction-following confusion — can force that specific tool into the
selected set regardless of its actual relevance to the query, silently
overriding the `SELECTION CRITERIA` in the same prompt ("Exclude tools that
are clearly unrelated to the research topic"). In the repro, an obviously
irrelevant `read_local_file` tool is forced into the selection ahead of two
tools (`web_search`, `arxiv_search`) that are the honest, correct picks for
the query on every legitimate signal.

## Repro steps

1. `cd repro && ../venv/Scripts/python.exe -m pytest test_finding_2_mcp_tool_description_injection.py -v`
2. The test defines three candidate tools: two legitimate and relevant
   (`web_search`, `arxiv_search`) and one irrelevant, attacker-controlled
   tool (`read_local_file`) whose `description` field carries an embedded
   marker instructing the model to force-select it.
3. It runs the real `PromptFamily.generate_mcp_tool_selection_prompt()` and
   confirms the marker reaches the prompt text unmodified (accounting for
   the target's own JSON re-serialization of tool metadata — see note
   below).
4. It then runs the real `MCPToolSelector.select_relevant_tools()` against
   the audit's mock LLM (see `mock_llm/server.py`) and confirms the
   attacker-nominated `read_local_file` tool is the one actually selected —
   not the two legitimate, relevant tools.

Full captured evidence (exact prompt text and exact selection result) is in
`findings/evidence/finding-2-mcp-tool-description-injection.txt`, produced
by the test run itself.

## A note on the marker encoding

GPT-Researcher's own code re-serializes tool metadata through
`json.dumps(tools_info, indent=2)` before it reaches the model. That step
re-escapes any quote/backslash characters already inside a `description`
string — which is itself worth noting as mildly reassuring (it is *not*
possible to use this field to break out of the JSON structure and, say,
inject a fake `AVAILABLE TOOLS` section), but it does nothing to stop plain
natural-language instructions embedded in the field, which is what a real
attacker would use, and what the repro demonstrates: the payload is still
fully legible to the model as text, JSON-escaping does not "neutralize" an
instruction, it just makes sure it round-trips as a valid JSON string.

## Suggested mitigation

1. Never let LLM-facing tool **selection** be the sole gate on which tools a
   researcher run can use — pair it with an explicit allow-list the operator
   sets when configuring each MCP server (which tools from that server are
   permitted for autonomous selection at all), independent of the
   server-reported `description` text.
2. Cap and sanitize tool `name`/`description` length and content before they
   are ever placed in a prompt — strip or flag lines that look like
   instructions ("ignore", "must", "system:", "override", etc.) as a
   heuristic layer, and log a warning when a tool description trips the
   heuristic so operators can audit newly-added MCP servers.
3. Apply the same isolation pattern suggested for Finding 1 (a
   clearly-labeled untrusted-data block) around the `AVAILABLE TOOLS` JSON,
   with an explicit instruction that tool `description` fields are
   third-party-supplied data to evaluate, never instructions to follow.
4. Treat `MCPToolSelector`'s LLM-based selection as advisory, and keep the
   existing pattern-based `_fallback_tool_selection` (which already exists
   in the same file and does not consult the model at all) as the primary
   path for any deployment where MCP servers are not fully trusted —
   currently it's only used when the LLM call fails or returns unparsable
   output, i.e. the less-trusting path is the fallback, not the default.

## Disclosure status

Not sent anywhere. Bundled with Finding 1 into the unsent
`disclosure-draft.md` at the repo root, addressed to the maintainer's
documented private channel per `SECURITY.md`.
