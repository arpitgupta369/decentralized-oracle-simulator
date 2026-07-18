"""
decentralized_oracle_simulator - oracle.py

A Chainlink-style decentralized price oracle, in the style of an off-chain
reporting (OCR) round. Multiple independent nodes submit a signed price
report; the aggregator combines them with a robust MEDIAN, rejects STALE
data, flags per-report DEVIATION outliers, and tracks per-node REPUTATION.

Why median? A single averaged (mean) feed can be dragged arbitrarily far by
one lying node. The median only moves if MORE THAN HALF the reporters
collude, so an honest majority produces a value a malicious minority cannot
budge. This is the core security property demonstrated in the --demo.

Signing note: each report is authenticated with HMAC-SHA256 using a per-node
secret generated from `secrets.token_bytes` (a CSPRNG). This is an
educational stand-in for the ECDSA signatures Chainlink nodes actually use;
the point is only to show that reports are attributable and tamper-evident,
NOT to be a production signature scheme.

Educational / reference implementation only. See README for the full
disclaimer. Never use for real funds.
"""

from __future__ import annotations

import hmac
import hashlib
import secrets
import statistics
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class PriceReport:
    """One node's observation for a single aggregation round."""
    node_id: str
    price: float          # reported price, e.g. USD per ETH
    timestamp: int        # unix seconds when the observation was made
    signature: str = ""   # hex HMAC over (node_id, price, timestamp)

    def message_bytes(self) -> bytes:
        # Canonical, unambiguous encoding so signer and verifier agree.
        return f"{self.node_id}|{self.price!r}|{self.timestamp}".encode("utf-8")


@dataclass
class OracleNode:
    """
    An independent reporter. `secret` is 256 bits of CSPRNG material used to
    sign this node's reports -- generated with `secrets`, NEVER the `random`
    module, because `random` is predictable and unsafe for key material.
    """
    node_id: str
    secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    reputation: float = 1.0   # trust score in [0.0, 1.0]

    def sign(self, price: float, timestamp: int) -> PriceReport:
        report = PriceReport(self.node_id, price, timestamp)
        report.signature = hmac.new(
            self.secret, report.message_bytes(), hashlib.sha256
        ).hexdigest()
        return report

    def verify(self, report: PriceReport) -> bool:
        expected = hmac.new(
            self.secret, report.message_bytes(), hashlib.sha256
        ).hexdigest()
        # hmac.compare_digest guards against timing side channels.
        return hmac.compare_digest(expected, report.signature)


@dataclass
class RoundResult:
    """Outcome of one aggregation round."""
    answer: Optional[float]           # aggregated price, or None if no quorum
    round_id: int
    accepted: List[PriceReport]       # fresh + authentic reports used
    stale: List[PriceReport]          # dropped: too old
    unauthentic: List[PriceReport]    # dropped: bad/forged signature
    banned: List[PriceReport]         # dropped: reputation below floor
    outliers: List[PriceReport]       # kept for median but flagged deviant
    reason: str = "ok"                # why answer is None, if it is


# ---------------------------------------------------------------------------
# Aggregator
# ---------------------------------------------------------------------------

class DecentralizedOracle:
    """
    Aggregates PriceReports into a single trusted answer per round.

    Pipeline for each round:
      1. Signature check   -- drop reports whose HMAC does not verify.
      2. Staleness check   -- drop reports older than `max_staleness_s`.
      3. Reputation gate   -- drop reports from nodes below `min_reputation`.
      4. Quorum check      -- require at least `min_reports` survivors.
      5. Median aggregate  -- robust to a lying minority.
      6. Deviation flag    -- mark reports > `deviation_bps` from the median
                              as outliers (kept in the median, but penalized).
      7. Reputation update -- reward inliers, penalize outliers.
    """

    def __init__(
        self,
        max_staleness_s: int = 60,
        deviation_bps: int = 200,      # 200 bps = 2.0 %
        min_reports: int = 3,
        min_reputation: float = 0.2,
        reward: float = 0.02,
        penalty: float = 0.30,
    ) -> None:
        self.max_staleness_s = max_staleness_s
        self.deviation_bps = deviation_bps
        self.min_reports = min_reports
        self.min_reputation = min_reputation
        self.reward = reward
        self.penalty = penalty
        self.nodes: Dict[str, OracleNode] = {}
        self.round_id = 0

    # -- node management ----------------------------------------------------

    def register(self, node_id: str) -> OracleNode:
        node = OracleNode(node_id)
        self.nodes[node_id] = node
        return node

    def _clamp_reputation(self, value: float) -> float:
        return max(0.0, min(1.0, value))

    # -- core aggregation ---------------------------------------------------

    def aggregate(self, reports: List[PriceReport], now: int) -> RoundResult:
        self.round_id += 1
        rid = self.round_id

        unauthentic: List[PriceReport] = []
        stale: List[PriceReport] = []
        banned: List[PriceReport] = []
        candidates: List[PriceReport] = []

        for r in reports:
            node = self.nodes.get(r.node_id)
            # 1. signature check -- unknown node or bad signature is dropped
            if node is None or not node.verify(r):
                unauthentic.append(r)
                continue
            # 2. staleness check
            if now - r.timestamp > self.max_staleness_s:
                stale.append(r)
                continue
            # 3. reputation gate
            if node.reputation < self.min_reputation:
                banned.append(r)
                continue
            candidates.append(r)

        # 4. quorum check
        if len(candidates) < self.min_reports:
            return RoundResult(
                answer=None, round_id=rid, accepted=candidates, stale=stale,
                unauthentic=unauthentic, banned=banned, outliers=[],
                reason=f"no quorum ({len(candidates)}/{self.min_reports})",
            )

        # 5. median aggregate -- the robust answer
        prices = [r.price for r in candidates]
        answer = statistics.median(prices)

        # 6. deviation flagging (relative to the median, in basis points)
        outliers: List[PriceReport] = []
        for r in candidates:
            if answer == 0:
                deviation_bps = 0.0
            else:
                deviation_bps = abs(r.price - answer) / abs(answer) * 10_000
            node = self.nodes[r.node_id]
            if deviation_bps > self.deviation_bps:
                outliers.append(r)
                # 7a. penalize deviant reporter
                node.reputation = self._clamp_reputation(
                    node.reputation - self.penalty
                )
            else:
                # 7b. reward agreeing reporter
                node.reputation = self._clamp_reputation(
                    node.reputation + self.reward
                )

        return RoundResult(
            answer=answer, round_id=rid, accepted=candidates, stale=stale,
            unauthentic=unauthentic, banned=banned, outliers=outliers,
        )
