# RateLimit Lens

Edge protocol utility for inspecting HTTP rate-limit headers and simulating client retry schedules.

## Features
- Parses **IETF Structured** (`RateLimit`, `RateLimit-Policy`), **Legacy** (`X-RateLimit-*` epoch/delta), **OpenAI/LLM Gateway** (`x-ratelimit-reset-requests` durations), and **RFC 9110** (`Retry-After` delta-seconds & HTTP-date).
- Flags protocol lints (missing `Retry-After` on exhausted quota, conflicting limits, past reset timestamps).
- Emits canonical IETF `RateLimit` and `RateLimit-Policy` headers.
- Simulates `equal-jitter`, `full-jitter`, `decorrelated`, `exponential`, and `linear` retry schedules.

## Endpoints
- `GET /` — Interactive responsive web UI.
- `GET /health` — Health check returning `{"ok":true}`.
- `POST /api/analyze` — JSON API accepting `{ headers, strategy, attempts, baseMs, maxMs, nowIso }`.