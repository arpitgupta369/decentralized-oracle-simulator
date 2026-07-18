"""
test_oracle.py -- correctness checks for the decentralized oracle.

Run:  python -m unittest -v test_oracle
  or: python test_oracle.py
"""

import unittest

from oracle import DecentralizedOracle, PriceReport


NOW = 1_000_000


def build(names):
    o = DecentralizedOracle(max_staleness_s=60, deviation_bps=200, min_reports=3)
    for name in names:
        o.register(name)
    return o


class TestSignatures(unittest.TestCase):
    def test_valid_signature_verifies(self):
        o = build(["a"])
        r = o.nodes["a"].sign(2000.0, NOW)
        self.assertTrue(o.nodes["a"].verify(r))

    def test_tampered_price_is_rejected(self):
        o = build(["a"])
        r = o.nodes["a"].sign(2000.0, NOW)
        r.price = 9999.0  # forge the value, keep the old signature
        self.assertFalse(o.nodes["a"].verify(r))

    def test_forged_signature_dropped_in_round(self):
        o = build(["a", "b", "c", "d"])
        good = [o.nodes[x].sign(2000.0, NOW - 5) for x in ("a", "b", "c")]
        forged = PriceReport("d", 2000.0, NOW - 5, signature="00" * 32)
        res = o.aggregate(good + [forged], NOW)
        self.assertIn("d", [r.node_id for r in res.unauthentic])
        self.assertEqual(len(res.accepted), 3)


class TestMedianAggregation(unittest.TestCase):
    def test_honest_median(self):
        o = build(["a", "b", "c"])
        reports = [
            o.nodes["a"].sign(1999.0, NOW),
            o.nodes["b"].sign(2000.0, NOW),
            o.nodes["c"].sign(2001.0, NOW),
        ]
        res = o.aggregate(reports, NOW)
        self.assertEqual(res.answer, 2000.0)

    def test_malicious_minority_cannot_move_median(self):
        o = build(["a", "b", "c", "d", "e"])
        prices = {"a": 2000.0, "b": 2001.0, "c": 1999.0,  # honest majority (3)
                  "d": 50000.0, "e": 1.0}                 # liars (2)
        reports = [o.nodes[k].sign(v, NOW) for k, v in prices.items()]
        res = o.aggregate(reports, NOW)
        self.assertEqual(res.answer, 2000.0)
        self.assertEqual(sorted(r.node_id for r in res.outliers), ["d", "e"])

    def test_mean_would_have_been_wrecked(self):
        # Sanity: prove the attack WOULD work against a naive average.
        prices = [2000.0, 2001.0, 1999.0, 50000.0, 1.0]
        mean = sum(prices) / len(prices)
        self.assertGreater(mean, 10000.0)  # mean is destroyed...
        import statistics
        self.assertEqual(statistics.median(prices), 2000.0)  # ...median is not


class TestStaleness(unittest.TestCase):
    def test_stale_report_rejected(self):
        o = build(["a", "b", "c", "d"])
        fresh = [o.nodes[x].sign(2000.0, NOW - 5) for x in ("a", "b", "c")]
        stale = o.nodes["d"].sign(2000.0, NOW - 999)
        res = o.aggregate(fresh + [stale], NOW)
        self.assertIn("d", [r.node_id for r in res.stale])
        self.assertEqual(len(res.accepted), 3)

    def test_all_stale_yields_no_quorum(self):
        o = build(["a", "b", "c"])
        reports = [o.nodes[x].sign(2000.0, NOW - 999) for x in ("a", "b", "c")]
        res = o.aggregate(reports, NOW)
        self.assertIsNone(res.answer)
        self.assertIn("no quorum", res.reason)


class TestReputation(unittest.TestCase):
    def test_liars_lose_reputation_honest_gain(self):
        o = build(["a", "b", "c", "d", "e"])
        prices = {"a": 2000.0, "b": 2001.0, "c": 1999.0, "d": 9000.0, "e": 1.0}
        reports = [o.nodes[k].sign(v, NOW) for k, v in prices.items()]
        o.aggregate(reports, NOW)
        self.assertLess(o.nodes["d"].reputation, 1.0)   # penalized
        self.assertLess(o.nodes["e"].reputation, 1.0)   # penalized
        self.assertEqual(o.nodes["a"].reputation, 1.0)  # already clamped at max

    def test_repeated_lies_get_node_banned(self):
        o = build(["a", "b", "c", "d"])
        # Drive node d's reputation below the 0.2 floor over several rounds.
        for _ in range(5):
            prices = {"a": 2000.0, "b": 2001.0, "c": 1999.0, "d": 9000.0}
            reports = [o.nodes[k].sign(v, NOW) for k, v in prices.items()]
            o.aggregate(reports, NOW)
        self.assertLess(o.nodes["d"].reputation, 0.2)
        # Next round: d is gated out before aggregation.
        prices = {"a": 2000.0, "b": 2001.0, "c": 1999.0, "d": 9000.0}
        reports = [o.nodes[k].sign(v, NOW) for k, v in prices.items()]
        res = o.aggregate(reports, NOW)
        self.assertIn("d", [r.node_id for r in res.banned])


class TestQuorum(unittest.TestCase):
    def test_below_min_reports_returns_none(self):
        o = build(["a", "b"])
        reports = [o.nodes[x].sign(2000.0, NOW) for x in ("a", "b")]
        res = o.aggregate(reports, NOW)
        self.assertIsNone(res.answer)


if __name__ == "__main__":
    unittest.main(verbosity=2)
