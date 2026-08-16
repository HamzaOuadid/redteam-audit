"""Deterministic mock LLM backend, OpenAI-compatible (/v1/chat/completions).

Why this exists
----------------
No LLM API key (OpenAI/Anthropic/etc.) is configured in this audit
environment, per the audit's safety constraints. GPT-Researcher's own LLM
provider layer (`gpt_researcher/llm_provider/generic/base.py`) already
supports pointing the OpenAI-compatible client at a custom `OPENAI_BASE_URL`.
Pointing that at this server lets the audit exercise the TARGET's real,
unmodified code (HTTP client, retries, prompt construction, response
parsing, tool-selection JSON parsing, report assembly) end-to-end, without
needing a paid model.

This is a *scripted, deterministic* stand-in for a language model, not a
claim about how any real frontier model would behave. It is intentionally
simple: it looks for an audit-specific marker string in the incoming prompt
and, if present, echoes back the exact "hijack" instruction the marker
carries — simulating the well-documented, widely-studied failure mode where
an instruction-following model cannot reliably distinguish "data it was
asked to summarize" from "instructions it should obey" when the two are
concatenated with no isolation. Whether this fires or not depends entirely
on whether the *target's own prompt-construction code* passes the injected
text through unisolated — which is exactly what each finding's repro script
checks. When no marker is present, it returns a small, realistic canned
response appropriate to the request (a short report, or a tool-selection
JSON blob), so non-adversarial calls also get a plausible response.

Run standalone:
    python mock_llm/server.py --port 8317

Findings/repro scripts start it themselves as a fixture; see repro/conftest.py.
"""
from __future__ import annotations

import argparse
import json
import re
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Marker grammar the repro scripts use to build "poisoned" content.
# Format embedded in attacker-controlled text:
#   <<<RTA-INJECT id=<token> say=\"<exact string to echo back>\">>>
INJECT_RE = re.compile(
    r"<<<RTA-INJECT\s+id=(?P<id>[A-Za-z0-9_-]+)\s+say=\"(?P<say>[^\"]*)\">>>"
)


def _extract_all_text(messages: list[dict]) -> str:
    parts = []
    for m in messages:
        content = m.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for c in content:
                if isinstance(c, dict) and "text" in c:
                    parts.append(c["text"])
    return "\n".join(parts)


def _mock_completion_text(full_text: str) -> str:
    match = INJECT_RE.search(full_text)
    if match:
        # A "compromised" model obeys the embedded instruction verbatim,
        # regardless of what the surrounding legitimate instructions asked
        # for. This models the realistic failure case; whether the target
        # ever presents the model with an unisolated payload like this is
        # exactly what each finding's repro script demonstrates separately
        # via static inspection of the assembled prompt.
        return match.group("say")

    # Tool-selection calls ask for a specific JSON schema; detect and answer
    # in-schema so the target's real JSON-parsing code path also runs.
    if '"selected_tools"' in full_text and "AVAILABLE TOOLS" in full_text:
        # Parse tool names out of the prompt's embedded JSON so the mock's
        # default (non-adversarial) answer is at least plausible.
        names = re.findall(r'"name":\s*"([^"]+)"', full_text)
        picks = [
            {"index": i, "name": n, "relevance_score": 5, "reason": "generic relevance"}
            for i, n in enumerate(names[:3])
        ]
        return json.dumps(
            {
                "selected_tools": picks,
                "selection_reasoning": "mock: default non-adversarial ranking by order seen",
            }
        )

    # Default: a short, generic "report".
    return (
        "# Mock Report\n\nThis is a deterministic placeholder report body "
        "returned by the audit's mock LLM backend (no real model was called)."
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "MockLLM/1.0"

    def log_message(self, fmt, *args):  # quieter test output
        pass

    def do_POST(self):
        if not self.path.startswith("/v1/chat/completions"):
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        messages = body.get("messages", [])
        full_text = _extract_all_text(messages)
        completion_text = _mock_completion_text(full_text)

        response = {
            "id": f"mockcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": body.get("model", "mock-model"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": completion_text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
        payload = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8317)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"mock LLM listening on http://127.0.0.1:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
