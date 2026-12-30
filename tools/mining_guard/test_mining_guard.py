import io
import json
import math
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mining_guard as mg


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeSource(mg.PriceSource):
    name = "fake"

    def __init__(self, prices=None, error=None):
        self.prices = list(prices or [])
        self.error = error
        self.calls = 0

    def read(self):
        self.calls += 1
        if self.error is not None:
            exc = self.error
            self.error = None
            raise exc
        if not self.prices:
            raise mg.GuardError("no_price")
        return self.prices.pop(0)


def base_cfg(**overrides):
    cfg = json.loads(json.dumps(mg.DEFAULT_CONFIG))
    cfg.update(overrides)
    cfg["mode"] = overrides.get("mode", "simulation")
    return cfg


def write_config(directory, payload):
    path = Path(directory) / "config.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


class ConfigTests(unittest.TestCase):
    def test_defaults_and_thresholds(self):
        cfg = base_cfg(mode="simulation", cost_per_bqt=0.10, min_margin_pct=10.0, hysteresis_pct=5.0)
        source = mg.SimulatedPriceSource(1.0, 2.0, 0.0, 1)
        guard = mg.MiningGuard(cfg, source, now_fn=FakeClock())
        self.assertAlmostEqual(guard.base_threshold, 0.11)
        self.assertAlmostEqual(guard.resume_threshold, 0.11 * 1.05)

    def test_min_price_floor(self):
        cfg = base_cfg(min_price=0.5, cost_per_bqt=0.1, min_margin_pct=10.0)
        guard = mg.MiningGuard(cfg, FakeSource([1.0]), now_fn=FakeClock())
        self.assertAlmostEqual(guard.base_threshold, 0.5)
        self.assertAlmostEqual(guard.resume_threshold, 0.525)

    def test_invalid_configs(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                {"mode": "nope"},
                {"mode": "simulation", "unknown": 1},
                {"cost_per_bqt": -1},
                {"cost_per_bqt": "x"},
                {"min_margin_pct": -0.1},
                {"hysteresis_pct": -1},
                {"poll_seconds": 0},
                {"mode": "manual"},  # missing price file
                {"mode": "manual", "manual": {"price_file": ""}},
                {"mode": "feed"},  # missing url
                {"mode": "feed", "feed": {"url": "http://example.com/p"}},
                {"mode": "feed", "feed": {"url": "https://user:pw@example.com/p"}},
                {"mode": "feed", "feed": {"url": "https://example.com/p", "timeout_seconds": 61}},
                {"mode": "feed", "feed": {"url": "https://example.com/p", "allowed_hosts": "x"}},
                {"mode": "simulation", "simulation": {"seed": True}},
                {"mode": "simulation", "simulation": {"start_price": 0}},
            ]
            for index, case in enumerate(cases):
                with self.subTest(case=case):
                    path = write_config(tmp, case)
                    with self.assertRaises(mg.ConfigError):
                        mg.load_config(path)

    def test_feed_allowlist_enforced_in_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_config(
                tmp,
                {
                    "mode": "feed",
                    "feed": {
                        "url": "https://api.example.com/price",
                        "allowed_hosts": ["other.example.com"],
                    },
                },
            )
            with self.assertRaises(mg.ConfigError):
                mg.load_config(path)

    def test_feed_config_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_config(
                tmp,
                {
                    "mode": "feed",
                    "feed": {
                        "url": "https://api.example.com/price?x=1",
                        "allowed_hosts": ["api.example.com"],
                        "json_path": "data.price",
                    },
                },
            )
            cfg = mg.load_config(path)
            self.assertEqual(cfg["feed"]["json_path"], "data.price")


class ManualSourceTests(unittest.TestCase):
    def test_manual_plain_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            price_file = Path(tmp) / "price.txt"
            price_file.write_text(" 0.42 \n", encoding="utf-8")
            source = mg.ManualPriceSource(str(price_file))
            self.assertAlmostEqual(source.read(), 0.42)

    def test_manual_json_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            price_file = Path(tmp) / "price.json"
            price_file.write_text('{"price": 0.75}', encoding="utf-8")
            source = mg.ManualPriceSource(str(price_file))
            self.assertAlmostEqual(source.read(), 0.75)

    def test_manual_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            price_file = Path(tmp) / "price.txt"
            source = mg.ManualPriceSource(str(price_file))
            with self.assertRaises(mg.GuardError):
                source.read()
            for payload in ["abc", "-1", "0", "nan", "inf", "", '{"value": 1}', '{"price": true}']:
                price_file.write_text(payload, encoding="utf-8")
                with self.assertRaises(mg.GuardError):
                    source.read()

    def test_manual_too_large(self):
        with tempfile.TemporaryDirectory() as tmp:
            price_file = Path(tmp) / "price.txt"
            price_file.write_text("1" * (mg.MAX_MANUAL_BYTES + 10), encoding="utf-8")
            with self.assertRaises(mg.GuardError):
                mg.ManualPriceSource(str(price_file)).read()


class SimulationSourceTests(unittest.TestCase):
    def test_deterministic_sequence(self):
        first = mg.SimulatedPriceSource(1.0, 2.0, 0.0, 42)
        second = mg.SimulatedPriceSource(1.0, 2.0, 0.0, 42)
        other = mg.SimulatedPriceSource(1.0, 2.0, 0.0, 43)
        seq_a = [first.read() for _ in range(10)]
        seq_b = [second.read() for _ in range(10)]
        seq_c = [other.read() for _ in range(10)]
        self.assertEqual(seq_a, seq_b)
        self.assertNotEqual(seq_a, seq_c)
        self.assertEqual(seq_a[0], 1.0)
        self.assertTrue(all(math.isfinite(value) and value > 0 for value in seq_a))

    def test_zero_step_is_constant(self):
        source = mg.SimulatedPriceSource(2.0, 0.0, 0.0, 7)
        self.assertEqual([source.read() for _ in range(3)], [2.0, 2.0, 2.0])


class FakeResponse:
    def __init__(self, body, status=200):
        self._body = body
        self.status = status

    def read(self, limit=-1):
        if limit is not None and limit >= 0:
            return self._body[:limit]
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        if self.error is not None:
            raise self.error
        return self.response


class FeedSourceTests(unittest.TestCase):
    def make_feed(self, **overrides):
        feed = json.loads(json.dumps(mg.DEFAULT_CONFIG["feed"]))
        feed.update({"url": "https://api.example.com/price", "allowed_hosts": ["api.example.com"]})
        feed.update(overrides)
        return feed

    def test_extract_dotted_and_index(self):
        self.assertEqual(mg._extract_path({"data": {"price": 2}}, "data.price"), 2)
        self.assertEqual(mg._extract_path({"items": [{"p": 3}]}, "items.0.p"), 3)
        with self.assertRaises(mg.GuardError):
            mg._extract_path({"data": {}}, "data.price")
        with self.assertRaises(mg.GuardError):
            mg._extract_path({"data": 1}, "data.price")

    def test_feed_success_and_request(self):
        opener = FakeOpener(response=FakeResponse(b'{"data": {"price": "0.25"}}'))
        with mock.patch.object(mg.urllib.request, "build_opener", return_value=opener):
            source = mg.FeedPriceSource(self.make_feed(json_path="data.price"))
            self.assertAlmostEqual(source.read(), 0.25)
        request, timeout = opener.requests[0]
        self.assertEqual(timeout, 5.0)
        self.assertEqual(request.get_header("User-agent"), mg.USER_AGENT)

    def test_feed_bad_payloads(self):
        bodies = [b"not json", b"[]", b'{"price": -1}', b'{"price": true}', b"x" * (mg.MAX_FEED_BYTES + 10)]
        for body in bodies:
            with self.subTest(body=body[:10]):
                opener = FakeOpener(response=FakeResponse(body))
                with mock.patch.object(mg.urllib.request, "build_opener", return_value=opener):
                    source = mg.FeedPriceSource(self.make_feed())
                    with self.assertRaises(mg.GuardError):
                        source.read()

    def test_feed_http_status_and_network_errors(self):
        opener = FakeOpener(response=FakeResponse(b'{"price": 1}', status=500))
        with mock.patch.object(mg.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(mg.GuardError):
                mg.FeedPriceSource(self.make_feed()).read()
        opener = FakeOpener(error=urllib.error.URLError("down"))
        with mock.patch.object(mg.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(mg.GuardError):
                mg.FeedPriceSource(self.make_feed()).read()

    def test_no_redirects_allowed(self):
        handler = mg._NoRedirect()
        with self.assertRaises(mg.GuardError):
            handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.com")

    def test_http_refused_unless_allowed(self):
        with self.assertRaises(mg.ConfigError):
            mg.FeedPriceSource(self.make_feed(url="http://api.example.com/price"))
        with mock.patch.object(mg.urllib.request, "build_opener", return_value=FakeOpener(response=FakeResponse(b'{"price": 1}'))):
            source = mg.FeedPriceSource(self.make_feed(url="http://api.example.com/price", allow_http=True))
            self.assertEqual(source.read(), 1.0)


class GuardDecisionTests(unittest.TestCase):
    def make_guard(self, prices, clock=None, **overrides):
        cfg = base_cfg(cost_per_bqt=0.10, min_margin_pct=10.0, min_price=0.12, hysteresis_pct=5.0, cooldown_seconds=60.0)
        cfg.update(overrides)
        clock = clock or FakeClock()
        source = FakeSource(prices)
        guard = mg.MiningGuard(cfg, source, now_fn=clock)
        return guard, source, clock

    def test_thresholds_and_hysteresis(self):
        guard, _, clock = self.make_guard([0.12, 0.13, 0.121, 0.11, 0.13, 0.125, 0.13])
        self.assertAlmostEqual(guard.base_threshold, 0.12)
        self.assertAlmostEqual(guard.resume_threshold, 0.126)

        d1 = guard.evaluate()
        self.assertFalse(d1.mining_allowed)
        self.assertEqual(d1.reason, "price_below_resume_threshold")

        d2 = guard.evaluate()
        self.assertTrue(d2.mining_allowed)
        self.assertEqual(d2.reason, "resume_allowed")

        d3 = guard.evaluate()
        self.assertTrue(d3.mining_allowed)
        self.assertEqual(d3.reason, "mining_allowed")

        d4 = guard.evaluate()
        self.assertFalse(d4.mining_allowed)
        self.assertEqual(d4.reason, "price_below_threshold")

        d5 = guard.evaluate()
        self.assertFalse(d5.mining_allowed)
        self.assertEqual(d5.reason, "cooldown_active")
        self.assertGreater(d5.cooldown_remaining_s, 0)

        clock.advance(61)
        d6 = guard.evaluate()
        self.assertFalse(d6.mining_allowed)
        self.assertEqual(d6.reason, "price_below_resume_threshold")

        d7 = guard.evaluate()
        self.assertTrue(d7.mining_allowed)
        self.assertEqual(d7.reason, "resume_allowed")

    def test_cooldown_blocks_resume_until_elapsed(self):
        guard, _, clock = self.make_guard([0.2, 0.05, 0.2, 0.2])
        self.assertTrue(guard.evaluate().mining_allowed)
        self.assertFalse(guard.evaluate().mining_allowed)
        self.assertFalse(guard.evaluate().mining_allowed)
        clock.advance(60)
        self.assertTrue(guard.evaluate().mining_allowed)

    def test_kill_switch_fails_closed_without_reading_price(self):
        with tempfile.TemporaryDirectory() as tmp:
            stop = Path(tmp) / "STOP"
            guard, source, clock = self.make_guard(
                [0.5, 0.5, 0.5], kill_switch_file=str(stop), cooldown_seconds=10.0
            )
            self.assertTrue(guard.evaluate().mining_allowed)
            calls = source.calls
            stop.write_text("stop", encoding="utf-8")
            d = guard.evaluate()
            self.assertFalse(d.mining_allowed)
            self.assertTrue(d.kill_switch)
            self.assertEqual(d.reason, "kill_switch")
            self.assertIsNone(d.price)
            self.assertEqual(source.calls, calls)
            stop.unlink()
            d2 = guard.evaluate()
            self.assertFalse(d2.mining_allowed)
            self.assertEqual(d2.reason, "cooldown_active")
            clock.advance(11)
            d3 = guard.evaluate()
            self.assertTrue(d3.mining_allowed)

    def test_source_error_fails_closed_and_recovers_with_cooldown(self):
        guard, source, clock = self.make_guard([0.5, 0.5, 0.5, 0.5], cooldown_seconds=30.0)
        self.assertTrue(guard.evaluate().mining_allowed)
        source.error = mg.GuardError("feed_unreachable")
        d = guard.evaluate()
        self.assertFalse(d.mining_allowed)
        self.assertEqual(d.reason, "feed_unreachable")
        self.assertIsNone(d.price)
        d2 = guard.evaluate()
        self.assertFalse(d2.mining_allowed)
        self.assertEqual(d2.reason, "cooldown_active")
        clock.advance(31)
        self.assertTrue(guard.evaluate().mining_allowed)

    def test_unexpected_source_exception_is_contained(self):
        class Boom(mg.PriceSource):
            def read(self):
                raise RuntimeError("boom")

        cfg = base_cfg(cost_per_bqt=0.0, min_price=0.0, hysteresis_pct=0.0, cooldown_seconds=0.0)
        guard = mg.MiningGuard(cfg, Boom(), now_fn=FakeClock())
        d = guard.evaluate()
        self.assertFalse(d.mining_allowed)
        self.assertEqual(d.reason, "price_source_error")

    def test_zero_cooldown_and_zero_threshold(self):
        cfg = base_cfg(cost_per_bqt=0.0, min_price=0.0, hysteresis_pct=0.0, cooldown_seconds=0.0)
        guard = mg.MiningGuard(cfg, FakeSource([0.01]), now_fn=FakeClock())
        d = guard.evaluate()
        self.assertTrue(d.mining_allowed)
        self.assertEqual(d.cooldown_remaining_s, 0.0)


class PersistenceAndCliTests(unittest.TestCase):
    def make_config(self, tmp, price=0.5):
        cfg = base_cfg(mode="simulation", cost_per_bqt=0.0, min_price=0.0, hysteresis_pct=0.0, cooldown_seconds=0.0)
        cfg["simulation"]["start_price"] = price
        cfg["simulation"]["step_pct"] = 0.0
        return write_config(tmp, cfg)

    def test_decision_file_and_state_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            decision = Path(tmp) / "nested" / "decision.json"
            log = Path(tmp) / "nested" / "guard.jsonl"
            cfg = base_cfg(cost_per_bqt=0.0, min_price=0.0, hysteresis_pct=0.0, cooldown_seconds=10.0)
            clock = FakeClock()
            guard = mg.MiningGuard(cfg, FakeSource([0.5]), log_path=str(log), decision_path=str(decision), now_fn=clock)
            d = guard.evaluate()
            self.assertTrue(d.mining_allowed)
            self.assertTrue(decision.is_file())
            saved = json.loads(decision.read_text(encoding="utf-8"))
            self.assertEqual(saved["mining_allowed"], True)
            self.assertEqual(len(log.read_text(encoding="utf-8").strip().splitlines()), 1)

            clock.advance(5)
            guard2 = mg.MiningGuard(cfg, FakeSource([0.5]), decision_path=str(decision), now_fn=clock)
            self.assertTrue(guard2.allowed)
            self.assertEqual(guard2.last_flip, d.last_flip_epoch)

    def test_corrupt_decision_file_starts_paused(self):
        with tempfile.TemporaryDirectory() as tmp:
            decision = Path(tmp) / "decision.json"
            decision.write_text("{not json", encoding="utf-8")
            cfg = base_cfg(cost_per_bqt=0.0, min_price=0.0, hysteresis_pct=0.0, cooldown_seconds=5.0)
            clock = FakeClock()
            guard = mg.MiningGuard(cfg, FakeSource([0.5]), decision_path=str(decision), now_fn=clock)
            self.assertFalse(guard.allowed)
            self.assertIsNone(guard.last_flip)

    def test_cli_once_exit_code_and_quiet(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self.make_config(tmp, price=0.5)
            decision = str(Path(tmp) / "decision.json")
            buffer = io.StringIO()
            with mock.patch("sys.stdout", buffer):
                code = mg.run(["--config", config, "--once", "--exit-code", "--decision-file", decision])
            self.assertEqual(code, 0)
            payload = json.loads(buffer.getvalue())
            self.assertTrue(payload["mining_allowed"])
            self.assertEqual(payload["mode"], "simulation")

    def test_cli_paused_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self.make_config(tmp, price=0.5)
            cfg = json.loads(Path(config).read_text(encoding="utf-8"))
            cfg["min_price"] = 100.0
            Path(config).write_text(json.dumps(cfg), encoding="utf-8")
            with mock.patch("sys.stdout", io.StringIO()):
                code = mg.run(["--config", config, "--once", "--exit-code"])
            self.assertEqual(code, 3)

    def test_cli_config_error(self):
        buffer = io.StringIO()
        with mock.patch("sys.stderr", buffer):
            code = mg.run(["--config", "/nonexistent/config.json", "--once"])
        self.assertEqual(code, 1)

    def test_cli_manual_mode_and_log_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            price_file = Path(tmp) / "price.txt"
            price_file.write_text("0.5", encoding="utf-8")
            config = write_config(
                tmp,
                {
                    "mode": "manual",
                    "cost_per_bqt": 0.0,
                    "min_price": 0.0,
                    "hysteresis_pct": 0.0,
                    "cooldown_seconds": 0.0,
                    "manual": {"price_file": str(price_file)},
                },
            )
            log = Path(tmp) / "guard.jsonl"
            decision = Path(tmp) / "decision.json"
            with mock.patch("sys.stdout", io.StringIO()):
                code = mg.run(
                    [
                        "--config",
                        config,
                        "--once",
                        "--log",
                        str(log),
                        "--decision-file",
                        str(decision),
                    ]
                )
            self.assertEqual(code, 0)
            text = log.read_text(encoding="utf-8")
            self.assertIn('"mining_allowed": true', text)
            self.assertEqual(json.loads(decision.read_text(encoding="utf-8"))["reason"], "resume_allowed")

    def test_feed_secret_not_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write_config(
                tmp,
                {
                    "mode": "feed",
                    "cost_per_bqt": 0.0,
                    "min_price": 0.0,
                    "hysteresis_pct": 0.0,
                    "cooldown_seconds": 0.0,
                    "feed": {
                        "url": "https://api.example.com/price?apikey=SUPERSECRET",
                        "allowed_hosts": ["api.example.com"],
                        "json_path": "price",
                    },
                },
            )
            log = Path(tmp) / "guard.jsonl"
            opener = FakeOpener(response=FakeResponse(b'{"price": 1.0}'))
            with mock.patch.object(mg.urllib.request, "build_opener", return_value=opener):
                with mock.patch("sys.stdout", io.StringIO()):
                    code = mg.run(["--config", config, "--once", "--log", str(log)])
            self.assertEqual(code, 0)
            text = log.read_text(encoding="utf-8")
            self.assertNotIn("SUPERSECRET", text)
            self.assertNotIn("apikey", text)


if __name__ == "__main__":
    unittest.main()
