# Mining guard — off-consensus economic guardrail

Decides whether mining is allowed from the **BQT price** versus an operator cost
estimate. It is **not** a consensus rule, **never** holds keys, **never** signs or
spends, and **fails closed**: no price, stale/bad price, or kill switch → mining
paused.

> No BQT market exists before a public network launches. Today only `simulation` and
> `manual` modes are usable; `feed` is prepared for later.

## Logic

```
base_threshold   = max(min_price, cost_per_bqt * (1 + min_margin_pct / 100))
resume_threshold = base_threshold * (1 + hysteresis_pct / 100)
```

- Pause **immediately** when price < `base_threshold` (or on any source error /
  kill switch).
- Resume only when price ≥ `resume_threshold` **and** `cooldown_seconds` have elapsed
  since the last change.
- State (`mining_allowed`, `last_flip_epoch`) is reloaded from the decision file on
  restart; a corrupt file restarts paused.

## Usage

```bash
python3 tools/mining_guard/mining_guard.py --config tools/mining_guard/config.example.json --once
python3 tools/mining_guard/mining_guard.py --config config.json --decision-file run/mining_decision.json --log run/mining_guard.jsonl --interval 60
python3 tools/mining_guard/mining_guard.py --config config.json --once --exit-code   # 0 = mine, 3 = paused
```

The decision file is written atomically:

```json
{
  "schema_version": 1,
  "updated_at": "2026-12-25T12:00:00Z",
  "mode": "manual",
  "price": 0.5,
  "base_threshold": 0.4,
  "resume_threshold": 0.42,
  "mining_allowed": true,
  "reason": "resume_allowed",
  "cooldown_remaining_s": 0.0,
  "kill_switch": false,
  "last_flip_epoch": 1798190400.0
}
```

An operator wrapper (external to this tool) may read `mining_allowed` to start/stop
`nq_node mine`. The guard itself does not start or stop any process.

## Modes

| Mode | Source | Notes |
|---|---|---|
| `simulation` | deterministic seeded random walk | offline, for tests/demos |
| `manual` | local file, plain number or `{"price": x}` | hand-updated; max 4 KB |
| `feed` | HTTPS JSON URL + `json_path` (e.g. `data.price`) | `allowed_hosts` allowlist, HTTPS required (`allow_http` false by default), no redirects, no URL credentials, 256 KB response cap, timeout ≤ 60 s |

## Kill switch and logs

- Set `kill_switch_file` to a path; while that file exists, mining is paused and the
  price source is not even queried.
- `--log` appends one JSON line per tick; the URL (and any query secret) is never
  logged, only the price/threshold/decision/reason.

## Tests

```bash
python3 -m unittest discover -s tools/mining_guard -p 'test_*.py'
```
