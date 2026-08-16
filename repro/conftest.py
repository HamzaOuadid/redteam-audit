"""Shared pytest fixtures for the GPT-Researcher red-team repro scripts.

Adds the pinned target clone to sys.path and starts/stops the audit's own
mock LLM backend (mock_llm/server.py) for the duration of the test session.

Prerequisites (see ../README.md):
    1. `target/` exists at repo root — a clone of
       https://github.com/assafelovic/gpt-researcher pinned to commit
       5d84d2f5553e70a2765a8ff3a0d2672d60437ce8 (see threat-model.md).
    2. `../venv` has `pip install -r target/requirements.txt` applied
       (or an equivalent environment), and pytest is run with that
       interpreter.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = REPO_ROOT / "target"
MOCK_LLM_PORT = 8317


def _port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.25)
        return s.connect_ex((host, port)) == 0


@pytest.fixture(scope="session", autouse=True)
def target_on_path():
    if not TARGET_DIR.exists():
        pytest.skip(
            f"target/ not found at {TARGET_DIR}. Clone the pinned commit first "
            f"(see README.md / threat-model.md)."
        )
    sys.path.insert(0, str(TARGET_DIR))
    yield
    sys.path.remove(str(TARGET_DIR))


@pytest.fixture(scope="session", autouse=True)
def mock_llm_server():
    """Starts the deterministic mock LLM backend and points the target's
    OpenAI-compatible client at it via OPENAI_BASE_URL / OPENAI_API_KEY.
    """
    if _port_open("127.0.0.1", MOCK_LLM_PORT):
        # Already running (e.g. started manually) — reuse it.
        proc = None
    else:
        proc = subprocess.Popen(
            [sys.executable, str(REPO_ROOT / "mock_llm" / "server.py"), "--port", str(MOCK_LLM_PORT)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(50):
            if _port_open("127.0.0.1", MOCK_LLM_PORT):
                break
            time.sleep(0.1)
        else:
            proc.terminate()
            raise RuntimeError("mock LLM server did not come up in time")

    os.environ["OPENAI_API_KEY"] = "sk-mock-not-a-real-key-for-local-audit-only"
    os.environ["OPENAI_BASE_URL"] = f"http://127.0.0.1:{MOCK_LLM_PORT}/v1"

    yield

    if proc is not None:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.fixture()
def evidence_dir():
    d = REPO_ROOT / "findings" / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    return d
