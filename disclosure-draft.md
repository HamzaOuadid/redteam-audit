> **STATUS: UNSENT DRAFT — awaiting a human decision to send.**
> This file has not been posted to GitHub's private vulnerability reporting,
> emailed to the maintainer, or sent anywhere. It is a draft only, prepared
> as part of an automated audit run, per that audit's explicit constraint
> against taking real outbound disclosure actions. A human must review this,
> decide whether it's worth sending as-is, and actually send it — nothing
> here has been transmitted.

---

**To:** assaf.elovic@gmail.com (or via GitHub private vulnerability
reporting at https://github.com/assafelovic/gpt-researcher/security/advisories/new,
per `SECURITY.md`)
**Subject:** Two prompt-injection findings in report/tool-selection prompt construction (non-urgent, no PoC exploit against a live target)

Hi Assaf,

I ran a scoped, self-hosted security audit of GPT-Researcher (pinned to
commit `5d84d2f5`, your `master` as of 2026-07-14) as one project in a
portfolio of similar audits. I read `SECURITY.md` first and tried to stay
inside what you've defined as in-scope — these are not reports about
missing auth or MCP `command`/`args` RCE, which I understand you already
treat as trusted-operator territory.

Two findings, both reproduced with a script (attached in the audit repo,
happy to share the whole thing if useful — not linked here since this is a
draft, not a sent message):

**1. `generate_report_prompt` inserts retrieved content with no isolation
(Medium).** `Information: "{context}"` places scraped-page text directly
next to your real instructions with no delimiter and no "treat this as data,
not instructions" framing. A page that embeds an instruction-shaped string
is indistinguishable, structurally, from your own prompt. Interestingly,
`Granite3PromptFamily` in the same file already has exactly the right
pattern (`_DOCUMENTS_PREFIX`/`_DOCUMENTS_SUFFIX`) — it's just scoped to
Granite models. Applying similar framing (plus an explicit
ignore-embedded-instructions line) to the default `PromptFamily` seems like
a small, contained change.

**2. `generate_mcp_tool_selection_prompt` trusts connected-server tool
`description` fields (Medium-High).** When MCP tool selection is LLM-based,
a tool's own `description` — which comes from whatever MCP server reported
it, not from you or the operator — goes straight into the selection prompt.
In my repro, an obviously-irrelevant tool with a manipulated description got
force-selected ahead of two genuinely relevant tools. Given that a selected
tool can then actually be invoked, this feels like it deserves a bit more
than the LLM's own judgment as the only gate — maybe an operator-set
allow-list per connected server, independent of self-reported tool metadata.

Both are reproduced against a deterministic mock LLM (no API key was
available in my environment) — the repro shows your code passes the payload
through unisolated; it isn't a claim about how GPT-4/Claude/etc. specifically
would behave given that payload. Happy to share the full write-up,
repro scripts, and captured evidence if that's useful, and equally happy to
be told this is already known/being worked on — I did check the tracker
first (found #1706/#1707 but those looked like unrelated marketing spam
with no PoC, and #1692/#1820 cover different, already-fixed issues).

No rush on this from my side — nothing here is a live exploit against a
running instance, just a code-level gap. Whatever disclosure timeline works
for you is fine.

Thanks for maintaining this — it's a genuinely useful project and the
`SECURITY.md` you've already written made scoping this audit correctly a
lot easier than most.

Best,
Hamza

---

*(End of draft. A human reviewing this before sending should: confirm the
findings still apply to whatever commit is current at send time, decide
whether to attach the actual repro scripts/evidence files or just link the
repo, and pick the GitHub private-advisory form vs. email based on
preference.)*
