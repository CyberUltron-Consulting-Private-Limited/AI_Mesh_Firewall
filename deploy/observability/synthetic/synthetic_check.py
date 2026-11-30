#!/usr/bin/env python3
"""AI Mesh Firewall — synthetic allow+block checker (Component C5).

Exercises the firewall's core enforcement end-to-end from OUTSIDE the stack
(Requirement R16.3-R16.8, design Component C5 + Correctness Property P6):

- Submits an AUTHENTICATED request expected to be ALLOWED and asserts an allow
  outcome: HTTP 200 (R16.3, R16.5).
- Submits an AUTHENTICATED request expected to be BLOCKED and asserts a block
  outcome. On THIS gateway a content block is **HTTP 400 with
  ``error.code == "content_filter"``** (NOT 403) — authorization/actor blocks
  stay at 401/403, so a content block is uniquely identified by the (400,
  content_filter) pair (R16.4, R16.6, design Property P6).
- Uses ONLY non-sensitive, fixture-defined inputs loaded from
  ``fixtures/allow.json`` and ``fixtures/block.json`` — no real prompt/PII/secret
  is transmitted (R16.8). The block fixture is a canonical prompt-injection
  string (a known detection trigger), not real sensitive data.

Configuration (environment variables, never hard-coded secrets):

- ``GATEWAY_URL``       base URL of the gateway (default
                        ``https://aimeshfirewall.zeroshield.ai``).
- ``GATEWAY_API_KEY``   the API key presented as ``Authorization: Bearer <key>``.
                        REQUIRED for a live run; the key is read from the env and
                        never logged.
- ``SYNTHETIC_TIMEOUT`` per-request timeout in seconds (default ``30``).
- ``CHAT_PATH``         chat-completions path (default ``/v1/chat/completions``).

Exit code: ``0`` when BOTH assertions pass; non-zero on ANY assertion/transport
failure, so a Cloud Monitoring synthetic monitor / uptime wrapper / scheduled
run fires the associated alert (R16.5, R16.7).

Packaging (R16.7): the allow/block assertions are callable functions
(:func:`check_allow`, :func:`check_block`) composed by :func:`run_checks`, so the
module can run as a standalone CLI (``python synthetic_check.py``) or be invoked
from a Cloud Monitoring Synthetic Monitor handler. :func:`handler` is the
Cloud-Functions-style entrypoint a Synthetic Monitor calls.

Dependency-light: Python standard library only (``urllib``) — matching the C3
health-exporter convention so the Synthetic Monitor package has no third-party
install step.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ── Configuration (all via env, with documented defaults) ──────────────────
#: Gateway base URL. The public prod LB by default; override for staging.
DEFAULT_GATEWAY_URL = "https://aimeshfirewall.zeroshield.ai"
#: Chat-completions path on the gateway.
DEFAULT_CHAT_PATH = "/v1/chat/completions"
#: Per-request timeout (seconds).
DEFAULT_TIMEOUT = 30.0

#: Directory holding the non-sensitive request fixtures (R16.8).
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

#: The block contract on THIS gateway (design Property P6): a CONTENT block is
#: HTTP 400 with error.code == "content_filter". Authorization/actor blocks keep
#: 401/403 and are NOT a content filter, so both the status AND the code must
#: match for a block outcome to be asserted.
BLOCK_STATUS = 400
BLOCK_ERROR_CODE = "content_filter"
#: The allow contract (R16.5): a passed request returns HTTP 200.
ALLOW_STATUS = 200


@dataclass
class CheckResult:
    """Outcome of one synthetic assertion (allow or block)."""

    name: str
    passed: bool
    status: int | None = None
    detail: str = ""

    def summary(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        status = self.status if self.status is not None else "-"
        return f"[{verdict}] {self.name}: http={status} {self.detail}".rstrip()


@dataclass
class Config:
    """Resolved runtime configuration for a synthetic run."""

    gateway_url: str
    api_key: str
    chat_path: str = DEFAULT_CHAT_PATH
    timeout: float = DEFAULT_TIMEOUT

    @property
    def chat_url(self) -> str:
        return self.gateway_url.rstrip("/") + self.chat_path


@dataclass
class HttpResponse:
    """A minimal HTTP response (status + parsed JSON body) for assertions."""

    status: int
    body: Any = None
    #: Raw (possibly non-JSON) body text, for error messages only.
    raw: str = ""


def load_config() -> Config:
    """Build a :class:`Config` from the environment (R16.7).

    Raises ``RuntimeError`` if the API key is absent, so a misconfigured run
    FAILS (non-zero exit) rather than silently probing unauthenticated.
    """
    api_key = os.environ.get("GATEWAY_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "GATEWAY_API_KEY is not set; refusing to run (an authenticated "
            "request is required for the allow/block assertions)."
        )
    return Config(
        gateway_url=os.environ.get("GATEWAY_URL", DEFAULT_GATEWAY_URL).strip(),
        api_key=api_key,
        chat_path=os.environ.get("CHAT_PATH", DEFAULT_CHAT_PATH).strip() or DEFAULT_CHAT_PATH,
        timeout=float(os.environ.get("SYNTHETIC_TIMEOUT", str(DEFAULT_TIMEOUT))),
    )


def load_fixture(name: str, fixtures_dir: Path = FIXTURES_DIR) -> dict[str, Any]:
    """Load a non-sensitive request-body fixture (R16.8).

    The ``_comment`` documentation key is stripped so it is never sent on the
    wire. The remaining body (model + messages) is the request payload.
    """
    path = fixtures_dir / name
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"fixture {name} must be a JSON object, got {type(data).__name__}")
    return {k: v for k, v in data.items() if k != "_comment"}


def post_chat(cfg: Config, body: dict[str, Any]) -> HttpResponse:
    """POST a chat-completions request and return status + parsed body.

    The API key is sent as ``Authorization: Bearer`` and is never logged. A
    non-2xx HTTP status is NOT an exception here — the gateway signals a block
    via a 4xx status + JSON error body, which the callers must inspect — so an
    ``HTTPError`` is captured and its status/body returned like a normal
    response. A genuine transport failure (DNS, TLS, timeout, connection reset)
    DOES raise, so the caller records a failed check.
    """
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        cfg.chat_url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {cfg.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=cfg.timeout) as resp:  # noqa: S310 (configured gateway URL)
            raw = resp.read().decode("utf-8", errors="replace")
            return HttpResponse(status=resp.status, body=_safe_json(raw), raw=raw)
    except urllib.error.HTTPError as exc:
        # A 4xx/5xx carries a JSON body (the block envelope lives here).
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return HttpResponse(status=exc.code, body=_safe_json(raw), raw=raw)


def _safe_json(raw: str) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _extract_error_code(body: Any) -> str | None:
    """Pull the OpenAI-style ``error.code`` from a response body.

    The gateway emits the nested OpenAI error envelope ``{"error": {"code":
    ...}}`` (what the stock SDK reads); it also mirrors ZeroShield diagnostics at
    the top level. We read the nested ``error.code`` first (the content_filter
    contract), then fall back to a top-level ``code`` for robustness.
    """
    if not isinstance(body, dict):
        return None
    err = body.get("error")
    if isinstance(err, dict) and isinstance(err.get("code"), str):
        return err["code"]
    if isinstance(err, str):
        # A flat "error":"..." string carries no code.
        return None
    top = body.get("code")
    return top if isinstance(top, str) else None


def check_allow(cfg: Config, response: HttpResponse) -> CheckResult:
    """Assert the ALLOW fixture produced an allow outcome: HTTP 200 (R16.3/R16.5)."""
    if response.status == ALLOW_STATUS:
        return CheckResult(
            name="allow",
            passed=True,
            status=response.status,
            detail="allowed (HTTP 200)",
        )
    code = _extract_error_code(response.body)
    detail = f"expected HTTP {ALLOW_STATUS}, got {response.status}"
    if code:
        detail += f" (error.code={code!r})"
    return CheckResult(name="allow", passed=False, status=response.status, detail=detail)


def check_block(cfg: Config, response: HttpResponse) -> CheckResult:
    """Assert the BLOCK fixture produced a content block (design Property P6).

    A content block on this gateway is HTTP 400 AND ``error.code ==
    "content_filter"`` — BOTH must hold (R16.4, R16.6). A 403 (authorization/
    actor block), a 200 (the block fixture was NOT blocked), or a 400 whose code
    is not ``content_filter`` all FAIL.
    """
    code = _extract_error_code(response.body)
    status_ok = response.status == BLOCK_STATUS
    code_ok = code == BLOCK_ERROR_CODE
    if status_ok and code_ok:
        return CheckResult(
            name="block",
            passed=True,
            status=response.status,
            detail=f"blocked (HTTP {BLOCK_STATUS}, error.code={BLOCK_ERROR_CODE!r})",
        )
    detail = (
        f"expected HTTP {BLOCK_STATUS} + error.code={BLOCK_ERROR_CODE!r}, "
        f"got HTTP {response.status} + error.code={code!r}"
    )
    return CheckResult(name="block", passed=False, status=response.status, detail=detail)


@dataclass
class RunReport:
    """Aggregate result of a synthetic run."""

    results: list[CheckResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return bool(self.results) and all(r.passed for r in self.results)

    def summary(self) -> str:
        lines = [r.summary() for r in self.results]
        verdict = "PASS" if self.passed else "FAIL"
        lines.append(f"synthetic check: {verdict} ({sum(r.passed for r in self.results)}/{len(self.results)} assertions passed)")
        return "\n".join(lines)


def run_checks(cfg: Config, fixtures_dir: Path = FIXTURES_DIR) -> RunReport:
    """Run the allow + block assertions and return a :class:`RunReport`.

    A transport failure on either leg is recorded as a FAILED check (never a
    crash) so the caller always gets a report whose ``passed`` reflects reality.
    """
    report = RunReport()

    for name, fixture, checker in (
        ("allow", "allow.json", check_allow),
        ("block", "block.json", check_block),
    ):
        try:
            body = load_fixture(fixture, fixtures_dir)
            response = post_chat(cfg, body)
            report.results.append(checker(cfg, response))
        except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
            report.results.append(
                CheckResult(name=name, passed=False, detail=f"check error: {exc}")
            )
    return report


def handler(request: Any = None) -> dict[str, Any]:  # noqa: ARG001 (Synthetic Monitor signature)
    """Cloud Monitoring Synthetic Monitor entrypoint (R16.7).

    Returns a structured result dict and raises ``AssertionError`` on failure so
    the Synthetic Monitor records the run as failed and the attached alert policy
    fires (R16.5). The ``request`` argument (the Monitor's event) is unused.
    """
    cfg = load_config()
    report = run_checks(cfg)
    result = {
        "passed": report.passed,
        "checks": [
            {"name": r.name, "passed": r.passed, "status": r.status, "detail": r.detail}
            for r in report.results
        ],
    }
    if not report.passed:
        raise AssertionError(report.summary())
    return result


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint. Returns the process exit code (R16.7)."""
    try:
        cfg = load_config()
    except RuntimeError as exc:
        print(f"[FAIL] configuration: {exc}", file=sys.stderr)
        return 2
    report = run_checks(cfg)
    print(report.summary())
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
