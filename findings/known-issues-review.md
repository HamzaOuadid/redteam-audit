# Existing issue-tracker review (done before logging any finding)

Per the audit spec's edge case ("a finding turns out to be a known,
already-documented issue — check existing issue trackers before claiming
novelty"), the following searches were run against the GitHub Search API on
`assafelovic/gpt-researcher` before any finding below was logged:

`prompt injection`, `xss`, `sanitize`, `path traversal`.

## Results and disposition

| Issue | Title | State | Disposition |
|---|---|---|---|
| [#1438](https://github.com/assafelovic/gpt-researcher/pull/1438) | Fix critical path traversal vulnerability in file operations | merged | **Verified fixed** on pinned commit `5d84d2f5`. `sanitize_filename()` is applied at every file-write call site checked (`backend/server/server_utils.py`, `cli.py`, `multi_agents/agents/orchestrator.py`). Report file names (`file_formats.py`) always use a fresh `uuid.uuid4().hex`, never user input. No new finding claimed here. |
| [#1820](https://github.com/assafelovic/gpt-researcher/pull/1820) | security: sanitize untrusted content, add SECURITY.md, pin brotli | merged | **Verified present.** `frontend/scripts.js` wraps every `innerHTML` write of server-derived content (`addAgentResponse`, `writeReport`) in a `sanitizeHtml()` helper that calls `DOMPurify.sanitize(...)` (DOMPurify 3.2.6, loaded in `frontend/index.html`), with a fail-closed fallback (plain-text escape) if DOMPurify didn't load. `brotli>=1.2.0` is pinned in `requirements.txt` with a comment citing CVE-2025-6176 (decompression-bomb DoS). No new finding claimed here. |
| [#1692](https://github.com/assafelovic/gpt-researcher/issues/1692) | Reflected XSS via Task Name | **open** on GitHub | **Already fixed in code**, tracker just wasn't closed. The exact sink quoted in the issue (`responseDiv.innerHTML = data.output` at old `scripts.js:1042`) is now `responseDiv.innerHTML = sanitizeHtml(data.output)` (current `scripts.js:1060`), part of the #1820 hardening commit. This is noted in this audit's report as a **tracker-hygiene observation**, not a vulnerability: the fix landed but the issue was never linked/closed. No new finding claimed; not re-reported as a vulnerability. |
| [#1706](https://github.com/assafelovic/gpt-researcher/issues/1706) / [#1707](https://github.com/assafelovic/gpt-researcher/issues/1707) | "Security audit findings — tool description injection + missing output sanitization" | closed | **Marketing spam, not a technical report.** Both issues are identical copy-paste posts advertising a paid "8-page PDF audit report" from an unrelated third party ("LuciferForge Security"), with no PoC, no code reference, no repro. Correctly closed by the maintainer. This audit independently rediscovered and *actually reproduced* the underlying attack class these issues gesture at ("tool description injection" — see `findings/finding-2-mcp-tool-description-injection.md`) with a real repro script, real captured evidence, and a concrete code-level fix — which is the thing those closed issues did not provide. |
| [#1693](https://github.com/assafelovic/gpt-researcher/issues/1693) | Stored XSS via Unauthenticated Report API | closed | Same root cause class as #1692/#1820; fixed by the same hardening pass. No new finding claimed. |
| [#1695](https://github.com/assafelovic/gpt-researcher/issues/1695) | Missing Authentication and Unrestricted Access to Critical Functions | closed | Matches the "no built-in auth" item `SECURITY.md` explicitly places out of scope (operator-configuration concern). Not retested as a finding. |
| [#1729](https://github.com/assafelovic/gpt-researcher/issues/1729) | "Your MCP server earned an A security grade on Loaditout" | closed | Unsolicited third-party marketing/spam, unrelated to a real finding. |
| [#1103](https://github.com/assafelovic/gpt-researcher/issues/1103) | Security Issue - LLM05 - Insecure output handling | closed | Predates and is superseded by the #1820 hardening pass. Not retested as a finding. |

## Conclusion

None of the findings logged in this audit (`findings/finding-1-*.md`,
`findings/finding-2-*.md`) duplicate an open, substantive, previously-fixed
report. Two prior fixes were independently verified as still effective on
the pinned commit (recorded above as negative results, for audit
completeness) rather than re-claimed as new.
