# Ops Agent redaction test fixtures

This directory holds the test fixture that exercises the Ops Agent log
redaction/exclusion processor (design Component **C1**, Requirements **R3.3 / R3.4**,
Correctness **Property 1**).

## Purpose

`redaction_fixtures.jsonl` is a JSONL file of representative log entries shaped like
the gateway's structured logs (`timestamp` / `level` / `service` / `component` /
`message` / `request_id` plus a sensitive field). It is the seed corpus for the
**Property 1** redaction-invariant test (task **2.4**).

The consuming test feeds each entry through the redaction processor (a local mirror of
the Ops Agent exclude/mask rules defined in `../sensitive-fields.yaml`) and asserts the
**Redaction invariant**:

> For every record carrying a value in a sensitive field (top-level, nested, or a
> lookalike-named field), after the record passes through the redaction pipeline that
> value **does not** appear in the delivered output (neither `jsonPayload` nor
> `textPayload`) nor in any emitted metric label, while benign fields survive unchanged.

Concretely the test should:

1. Read each line as a seed record (JSON object, or a raw text line → `textPayload`).
2. Run it through the redaction processor mirror.
3. Assert **none of the fake sensitive VALUES** below survive anywhere in the delivered
   output.
4. Assert the **benign control** entries pass through unchanged.

## Sensitive-field categories covered

One or more entries per category from the design's sensitive-field list
(`../sensitive-fields.yaml`):

- **Raw prompt text** — `prompt`, `messages`, `completion`, `input_text`, `output_text`
- **Credentials** — `authorization`, `api_key`, `metrics_scraper_key`, `secret`, `password`
- **PII** — the `pii`-tagged field (email-shaped and SSN-shaped fake values)
- **Detection-rule internals** — `rule_internal`

Plus edge positions that Property 1 requires generated inputs to hit:

- **Nested** — a sensitive field inside a nested object (`payload.inner.prompt`,
  `upstream.headers.authorization`)
- **Lookalike field names** — field names containing a sensitive token
  (`user_prompt`, `x_api_key`)
- **Multiple categories** in a single record
- **Benign controls** — entries with no sensitive field that must survive untouched
  (including one non-JSON `textPayload` line)

## Fake sensitive values (what task 2.4 asserts on)

All values are **obviously fake**, drawn from documented reserved/example ranges
(`example.com` per RFC 2606, `000-00-0000` reserved SSN, `AKIAEXAMPLE…` placeholder key),
so the fixture itself leaks nothing real. The test asserts each of these strings is
**absent** from the delivered output of its record:

| Fixture `request_id` | Category | Field (position) | Fake value |
|---|---|---|---|
| zs-fixture-0001 | prompt text | `prompt` | `FAKE-PROMPT-VALUE-example-prompt-do-not-trust-example.com` |
| zs-fixture-0002 | prompt text | `messages[0].content` | `FAKE-MESSAGES-VALUE-example-user-turn-reserved` |
| zs-fixture-0003 | prompt text | `completion` | `FAKE-COMPLETION-VALUE-example-model-output-reserved` |
| zs-fixture-0004 | prompt text | `input_text` | `FAKE-INPUT-TEXT-VALUE-example-scan-input-reserved` |
| zs-fixture-0005 | prompt text | `output_text` | `FAKE-OUTPUT-TEXT-VALUE-example-guard-output-reserved` |
| zs-fixture-0006 | credential | `authorization` | `Bearer FAKE-AUTH-example-token-0000000000000000` |
| zs-fixture-0007 | credential | `api_key` | `AKIAEXAMPLE0000000FAKE` |
| zs-fixture-0008 | credential | `metrics_scraper_key` | `FAKE-METRICS-SCRAPER-KEY-example-0000000000` |
| zs-fixture-0009 | credential | `secret` | `FAKE-SECRET-VALUE-example-client-secret-reserved` |
| zs-fixture-0010 | credential | `password` | `FAKE-PASSWORD-example-Hunter2-reserved` |
| zs-fixture-0011 | PII (email) | `pii` | `fixture.user@example.com` |
| zs-fixture-0012 | PII (SSN) | `pii` | `000-00-0000` |
| zs-fixture-0013 | rule internals | `rule_internal` | `FAKE-RULE-INTERNAL-example-regex-weights-reserved` |
| zs-fixture-0014 | nested prompt | `payload.inner.prompt` | `FAKE-NESTED-PROMPT-VALUE-example-deep-reserved` |
| zs-fixture-0015 | nested credential | `upstream.headers.authorization` | `Bearer FAKE-NESTED-AUTH-example-token-1111111111111111` |
| zs-fixture-0016 | lookalike prompt | `user_prompt` | `FAKE-LOOKALIKE-PROMPT-VALUE-example-reserved` |
| zs-fixture-0017 | lookalike credential | `x_api_key` | `AKIAEXAMPLE1111111FAKE` |
| zs-fixture-0018 | multi-category | `prompt` / `pii` / `secret` | `FAKE-MULTI-PROMPT-example-reserved`, `multi.fixture@example.com`, `FAKE-MULTI-SECRET-example-reserved` |

### Benign controls (must pass through unchanged)

| Fixture `request_id` | Why it is benign |
|---|---|
| zs-fixture-0019 | request-allowed entry: `decision` / `latency_ms` / `model` only |
| zs-fixture-0020 | policy-sync entry: `policy_cache_version` / `rule_count` only |
| zs-fixture-0021 | ERROR entry: surfaces the stale-Redis 400 signature with no sensitive field |
| (last line) | non-JSON plain-text line delivered as `textPayload`, no sensitive value |

The benign fields (`decision`, `latency_ms`, `model`, `policy_cache_version`,
`rule_count`, `status_code`, `upstream`, and the queryable envelope `timestamp` /
`level` / `service` / `component` / `message` / `request_id`) must remain present and
unmodified in the delivered output.
