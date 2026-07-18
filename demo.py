"""
demo.py -- narrated walkthrough of the decentralized oracle.

Run:  python demo.py

Shows three scenarios:
  A. Honest quorum          -> clean median answer.
  B. Malicious minority     -> the median does NOT move.
  C. Stale + forged reports -> both are rejected; reputation reacts.

Console output is intentionally plain ASCII (Windows cp1252 safe).
"""

from oracle import DecentralizedOracle, OracleNode


BAR = "=" * 68


def show(title: str) -> None:
    print()
    print(BAR)
    print(title)
    print(BAR)


def rep_line(oracle: DecentralizedOracle) -> None:
    parts = [f"{nid}={n.reputation:.2f}" for nid, n in oracle.nodes.items()]
    print("  reputations: " + "  ".join(parts))


def main() -> None:
    NOW = 1_000_000  # a fixed "current" unix time for reproducibility

    oracle = DecentralizedOracle(
        max_staleness_s=60,
        deviation_bps=200,   # 2 % band around the median
        min_reports=3,
    )
    for name in ["alice", "bob", "carol", "dave", "erin", "frank", "mallory"]:
        oracle.register(name)
    n = oracle.nodes

    # ---- Scenario A: honest quorum -------------------------------------
    show("SCENARIO A: seven honest nodes report ETH/USD ~ 2000")
    honest_prices = {
        "alice": 2001.5, "bob": 1999.0, "carol": 2000.0, "dave": 2002.2,
        "erin": 1998.7, "frank": 2000.9, "mallory": 2001.1,
    }
    reports = [n[nid].sign(p, NOW - 5) for nid, p in honest_prices.items()]
    res = oracle.aggregate(reports, NOW)
    print(f"  reports in : {len(reports)}")
    print(f"  accepted   : {len(res.accepted)}")
    print(f"  MEDIAN     : {res.answer:.2f}")
    print(f"  outliers   : {[r.node_id for r in res.outliers]}")
    rep_line(oracle)

    # ---- Scenario B: malicious minority --------------------------------
    show("SCENARIO B: three of seven nodes LIE (report 9000 / 100)")
    attack_prices = {
        "alice": 2000.0, "bob": 2001.0, "carol": 1999.5, "dave": 2000.5,
        "erin": 9000.0,       # liar (pump)
        "frank": 100.0,       # liar (dump)
        "mallory": 9000.0,    # liar (pump)
    }
    reports = [n[nid].sign(p, NOW - 5) for nid, p in attack_prices.items()]
    res = oracle.aggregate(reports, NOW)
    print(f"  honest nodes : 4    malicious nodes : 3")
    print(f"  MEDIAN       : {res.answer:.2f}   <- still ~2000, attack failed")
    print(f"  flagged liars: {sorted(r.node_id for r in res.outliers)}")
    rep_line(oracle)
    assert 1999.0 <= res.answer <= 2001.0, "median should resist the minority"

    # ---- Scenario C: staleness + forgery -------------------------------
    show("SCENARIO C: one stale report, one forged signature")
    good = [
        n["alice"].sign(2000.0, NOW - 5),
        n["bob"].sign(2000.5, NOW - 10),
        n["carol"].sign(1999.5, NOW - 8),
    ]
    stale = n["dave"].sign(2000.0, NOW - 120)          # 120s old > 60s limit
    forged = n["erin"].sign(2000.0, NOW - 5)
    forged.price = 2000.0                               # keep displayed price
    forged.signature = "deadbeef" * 8                   # but tamper signature
    reports = good + [stale, forged]
    res = oracle.aggregate(reports, NOW)
    print(f"  reports in    : {len(reports)}")
    print(f"  MEDIAN        : {res.answer:.2f}")
    print(f"  rejected stale: {[r.node_id for r in res.stale]}")
    print(f"  rejected fake : {[r.node_id for r in res.unauthentic]}")
    rep_line(oracle)

    show("RESULT: median is robust; stale + forged reports are rejected.")


if __name__ == "__main__":
    main()
