#!/usr/bin/env python3
"""Off-consensus mining guard: decides when mining is allowed from the BQT price.

Fail-closed operator tool. Never holds keys, signs, or spends. Not a consensus rule.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

SCHEMA_VERSION = 1
MAX_MANUAL_BYTES = 4096
MAX_FEED_BYTES = 262144
USER_AGENT = "nakamoto-q-mining-guard/1.0"

DEFAULT_CONFIG: dict[str, Any] = {
    "mode": "simulation",
    "cost_per_bqt": 0.0,
    "min_margin_pct": 10.0,
    "min_price": 0.0,
    "hysteresis_pct": 5.0,
    "cooldown_seconds": 60.0,
    "poll_seconds": 60.0,
    "kill_switch_file": "",
    "decision_file": "",
    "manual": {"price_file": ""},
    "simulation": {
        "start_price": 1.0,
        "step_pct": 2.0,
        "drift_pct": 0.0,
        "seed": 1,
    },
    "feed": {
        "url": "",
        "json_path": "price",
        "timeout_seconds": 5.0,
        "allowed_hosts": [],
        "allow_http": False,
    },
}


class GuardError(Exception):
    pass


class ConfigError(GuardError):
    pass


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _finite(value: Any, name: str) -> float:
    if not _is_number(value):
        raise ConfigError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise ConfigError(f"{name} must be finite")
    return number


def _non_negative(value: Any, name: str) -> float:
    number = _finite(value, name)
    if number < 0:
        raise ConfigError(f"{name} must be >= 0")
    return number


def _positive(value: Any, name: str) -> float:
    number = _finite(value, name)
    if number <= 0:
        raise ConfigError(f"{name} must be > 0")
    return number


def _merge_defaults(defaults: dict[str, Any], supplied: dict[str, Any], where: str) -> dict[str, Any]:
    if not isinstance(supplied, dict):
        raise ConfigError(f"{where} must be an object")
    unknown = set(supplied) - set(defaults)
    if unknown:
        raise ConfigError(f"unknown config key(s) in {where}: {', '.join(sorted(unknown))}")
    merged = dict(defaults)
    for key, value in supplied.items():
        if isinstance(defaults[key], dict):
            merged[key] = _merge_defaults(defaults[key], value, f"{where}.{key}")
        else:
            merged[key] = value
    return merged


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    return value


def load_config(path: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config: {exc.strerror or exc}") from exc
    try:
        supplied = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config is not valid JSON: {exc.msg}") from exc
    if not isinstance(supplied, dict):
        raise ConfigError("config root must be an object")
    cfg = _merge_defaults(DEFAULT_CONFIG, supplied, "config")

    mode = _string(cfg["mode"], "mode")
    if mode not in ("simulation", "manual", "feed"):
        raise ConfigError("mode must be one of: simulation, manual, feed")
    cfg["mode"] = mode

    cfg["cost_per_bqt"] = _non_negative(cfg["cost_per_bqt"], "cost_per_bqt")
    cfg["min_margin_pct"] = _non_negative(cfg["min_margin_pct"], "min_margin_pct")
    cfg["min_price"] = _non_negative(cfg["min_price"], "min_price")
    cfg["hysteresis_pct"] = _non_negative(cfg["hysteresis_pct"], "hysteresis_pct")
    cfg["cooldown_seconds"] = _non_negative(cfg["cooldown_seconds"], "cooldown_seconds")
    cfg["poll_seconds"] = _positive(cfg["poll_seconds"], "poll_seconds")
    cfg["kill_switch_file"] = _string(cfg["kill_switch_file"], "kill_switch_file")
    cfg["decision_file"] = _string(cfg["decision_file"], "decision_file")

    manual = cfg["manual"]
    manual["price_file"] = _string(manual["price_file"], "manual.price_file")
    if mode == "manual" and not manual["price_file"]:
        raise ConfigError("manual.price_file is required in manual mode")

    sim = cfg["simulation"]
    sim["start_price"] = _positive(sim["start_price"], "simulation.start_price")
    sim["step_pct"] = _non_negative(sim["step_pct"], "simulation.step_pct")
    sim["drift_pct"] = _finite(sim["drift_pct"], "simulation.drift_pct")
    if not isinstance(sim["seed"], int) or isinstance(sim["seed"], bool):
        raise ConfigError("simulation.seed must be an integer")

    feed = cfg["feed"]
    feed["url"] = _string(feed["url"], "feed.url")
    feed["json_path"] = _string(feed["json_path"], "feed.json_path")
    if not feed["json_path"]:
        raise ConfigError("feed.json_path must not be empty")
    feed["timeout_seconds"] = _positive(feed["timeout_seconds"], "feed.timeout_seconds")
    if feed["timeout_seconds"] > 60:
        raise ConfigError("feed.timeout_seconds must be <= 60")
    if not isinstance(feed["allowed_hosts"], list) or not all(
        isinstance(host, str) for host in feed["allowed_hosts"]
    ):
        raise ConfigError("feed.allowed_hosts must be a list of strings")
    feed["allowed_hosts"] = [host.strip().lower() for host in feed["allowed_hosts"] if host.strip()]
    if not isinstance(feed["allow_http"], bool):
        raise ConfigError("feed.allow_http must be a boolean")
    if mode == "feed":
        _validate_feed_url(feed)
    return cfg


def _validate_feed_url(feed: dict[str, Any]) -> urllib.parse.SplitResult:
    url = feed["url"]
    if not url:
        raise ConfigError("feed.url is required in feed mode")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ConfigError("feed.url is not a valid URL") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ConfigError("feed.url must use https")
    if scheme == "http" and not feed["allow_http"]:
        raise ConfigError("feed.url must use https (set feed.allow_http for local testing)")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("feed.url must not contain credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ConfigError("feed.url must contain a host")
    if feed["allowed_hosts"] and host not in feed["allowed_hosts"]:
        raise ConfigError("feed.url host is not in feed.allowed_hosts")
    return parsed


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise GuardError("feed_redirect_not_allowed")


def _parse_positive_price(value: Any, what: str) -> float:
    if isinstance(value, bool):
        raise GuardError(f"{what} is not a number")
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise GuardError(f"{what} is empty")
        try:
            value = float(text)
        except ValueError as exc:
            raise GuardError(f"{what} is not a number") from exc
    if not _is_number(value):
        raise GuardError(f"{what} is not a number")
    number = float(value)
    if not math.isfinite(number):
        raise GuardError(f"{what} is not finite")
    if number <= 0:
        raise GuardError(f"{what} must be > 0")
    return number


def _extract_path(data: Any, path: str) -> Any:
    current = data
    for token in path.split("."):
        if not token:
            raise GuardError("feed_path_invalid")
        if isinstance(current, dict):
            if token not in current:
                raise GuardError("feed_path_missing")
            current = current[token]
        elif isinstance(current, list) and token.isdigit():
            index = int(token)
            if index < 0 or index >= len(current):
                raise GuardError("feed_path_missing")
            current = current[index]
        else:
            raise GuardError("feed_path_missing")
    return current


class PriceSource:
    name = "base"

    def read(self) -> float:
        raise NotImplementedError


class ManualPriceSource(PriceSource):
    name = "manual"

    def __init__(self, price_file: str):
        self.price_file = price_file

    def read(self) -> float:
        path = Path(self.price_file)
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_MANUAL_BYTES + 1)
        except OSError as exc:
            raise GuardError("manual_price_unavailable") from exc
        if len(raw) > MAX_MANUAL_BYTES:
            raise GuardError("manual_price_too_large")
        try:
            text = raw.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise GuardError("manual_price_invalid_encoding") from exc
        if not text:
            raise GuardError("manual_price_empty")
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            return _parse_positive_price(text, "manual price")
        if isinstance(value, dict):
            if "price" not in value:
                raise GuardError("manual_price_missing_field")
            value = value["price"]
        return _parse_positive_price(value, "manual price")


class SimulatedPriceSource(PriceSource):
    name = "simulation"

    def __init__(self, start_price: float, step_pct: float, drift_pct: float, seed: int):
        self._price = float(start_price)
        self._step = float(step_pct) / 100.0
        self._drift = float(drift_pct) / 100.0
        self._rng = random.Random(seed)
        self._first = True

    def read(self) -> float:
        if self._first:
            self._first = False
            return self._price
        shock = self._rng.uniform(-1.0, 1.0) * self._step
        self._price *= math.exp(self._drift + shock)
        return self._price


class FeedPriceSource(PriceSource):
    name = "feed"

    def __init__(self, feed: dict[str, Any]):
        self._feed = feed
        self._parsed = _validate_feed_url(feed)
        self._opener = urllib.request.build_opener(_NoRedirect())

    def read(self) -> float:
        request = urllib.request.Request(
            self._feed["url"],
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=self._feed["timeout_seconds"]) as response:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.getcode()
                if status != 200:
                    raise GuardError("feed_http_status")
                raw = response.read(MAX_FEED_BYTES + 1)
        except GuardError:
            raise
        except urllib.error.URLError as exc:
            raise GuardError("feed_unreachable") from exc
        except OSError as exc:
            raise GuardError("feed_unreachable") from exc
        if len(raw) > MAX_FEED_BYTES:
            raise GuardError("feed_response_too_large")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GuardError("feed_invalid_json") from exc
        value = _extract_path(data, self._feed["json_path"])
        return _parse_positive_price(value, "feed price")


def make_source(cfg: dict[str, Any]) -> PriceSource:
    if cfg["mode"] == "manual":
        return ManualPriceSource(cfg["manual"]["price_file"])
    if cfg["mode"] == "simulation":
        sim = cfg["simulation"]
        return SimulatedPriceSource(
            sim["start_price"], sim["step_pct"], sim["drift_pct"], sim["seed"]
        )
    return FeedPriceSource(cfg["feed"])


@dataclass
class Decision:
    schema_version: int
    updated_at: str
    updated_epoch: float
    mode: str
    price: Optional[float]
    base_threshold: float
    resume_threshold: float
    mining_allowed: bool
    reason: str
    cooldown_remaining_s: float
    kill_switch: bool
    last_flip_epoch: Optional[float]


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


class MiningGuard:
    def __init__(
        self,
        cfg: dict[str, Any],
        source: PriceSource,
        log_path: Optional[str] = None,
        decision_path: Optional[str] = None,
        now_fn: Callable[[], float] = time.time,
    ):
        self.cfg = cfg
        self.source = source
        self.log_path = Path(log_path) if log_path else None
        self.decision_path = Path(decision_path) if decision_path else None
        self.now_fn = now_fn
        self.base_threshold = max(
            cfg["min_price"], cfg["cost_per_bqt"] * (1.0 + cfg["min_margin_pct"] / 100.0)
        )
        self.resume_threshold = self.base_threshold * (1.0 + cfg["hysteresis_pct"] / 100.0)
        self.allowed = False
        self.last_flip: Optional[float] = None
        self._load_state()

    def _load_state(self) -> None:
        if not self.decision_path or not self.decision_path.is_file():
            return
        try:
            data = json.loads(self.decision_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        allowed = data.get("mining_allowed")
        if isinstance(allowed, bool):
            self.allowed = allowed
        last = data.get("last_flip_epoch")
        if _is_number(last) and math.isfinite(float(last)):
            self.last_flip = float(last)

    def _kill_switch_active(self) -> bool:
        return bool(self.cfg["kill_switch_file"]) and os.path.exists(self.cfg["kill_switch_file"])

    def evaluate(self) -> Decision:
        now = self.now_fn()
        kill = self._kill_switch_active()
        price: Optional[float] = None
        error: Optional[str] = None
        if not kill:
            try:
                price = self.source.read()
            except GuardError as exc:
                error = str(exc) or "price_unavailable"
            except Exception:
                error = "price_source_error"

        previous = self.allowed
        cooldown = self.cfg["cooldown_seconds"]
        elapsed = None if self.last_flip is None else max(0.0, now - self.last_flip)

        if kill:
            allowed = False
            reason = "kill_switch"
        elif error is not None:
            allowed = False
            reason = error
        elif previous:
            if price is not None and price >= self.base_threshold:
                allowed = True
                reason = "mining_allowed"
            else:
                allowed = False
                reason = "price_below_threshold"
        else:
            if price is not None and price >= self.resume_threshold:
                if elapsed is not None and elapsed < cooldown:
                    allowed = False
                    reason = "cooldown_active"
                else:
                    allowed = True
                    reason = "resume_allowed"
            elif price is not None and price >= self.base_threshold:
                allowed = False
                reason = "price_below_resume_threshold"
            else:
                allowed = False
                reason = "price_below_threshold"

        if allowed != previous:
            self.allowed = allowed
            self.last_flip = now
            elapsed = 0.0
        remaining = 0.0
        if not allowed and elapsed is not None and cooldown > 0:
            remaining = max(0.0, cooldown - elapsed)

        decision = Decision(
            schema_version=SCHEMA_VERSION,
            updated_at=_iso(now),
            updated_epoch=now,
            mode=self.cfg["mode"],
            price=price,
            base_threshold=self.base_threshold,
            resume_threshold=self.resume_threshold,
            mining_allowed=allowed,
            reason=reason,
            cooldown_remaining_s=remaining,
            kill_switch=kill,
            last_flip_epoch=self.last_flip,
        )
        self._persist(decision)
        return decision

    def _persist(self, decision: Decision) -> None:
        payload = json.dumps(asdict(decision), sort_keys=True)
        if self.decision_path:
            try:
                _atomic_write(self.decision_path, payload + "\n")
            except OSError:
                pass
        if self.log_path:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(payload + "\n")
            except OSError:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Off-consensus BQT mining guard (fail-closed)")
    parser.add_argument("--config", required=True, help="path to JSON config")
    parser.add_argument("--once", action="store_true", help="evaluate one tick and exit")
    parser.add_argument("--ticks", type=int, default=None, help="number of ticks before exit")
    parser.add_argument("--interval", type=float, default=None, help="seconds between ticks")
    parser.add_argument("--log", default=None, help="JSONL log file (appended)")
    parser.add_argument("--decision-file", default=None, help="override config decision file")
    parser.add_argument("--exit-code", action="store_true", help="exit 0 if mining allowed, 3 if paused")
    parser.add_argument("--quiet", action="store_true", help="do not print decisions to stdout")
    return parser


def run(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1
    if args.ticks is not None and args.ticks < 1:
        print("config error: --ticks must be >= 1", file=sys.stderr)
        return 1
    interval = args.interval if args.interval is not None else cfg["poll_seconds"]
    if interval < 0 or not math.isfinite(interval):
        print("config error: --interval must be a finite value >= 0", file=sys.stderr)
        return 1
    decision_path = args.decision_file if args.decision_file is not None else (cfg["decision_file"] or None)
    try:
        source = make_source(cfg)
    except GuardError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1
    guard = MiningGuard(cfg, source, log_path=args.log, decision_path=decision_path)

    if args.once:
        ticks: Optional[int] = 1
    else:
        ticks = args.ticks
    index = 0
    last: Optional[Decision] = None
    try:
        while ticks is None or index < ticks:
            last = guard.evaluate()
            payload = json.dumps(asdict(last), sort_keys=True)
            if not args.quiet:
                print(payload, flush=True)
            index += 1
            if ticks is not None and index >= ticks:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    if args.exit_code and last is not None:
        return 0 if last.mining_allowed else 3
    return 0


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
