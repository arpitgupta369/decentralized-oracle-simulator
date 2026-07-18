# Decentralized Oracle Simulator

**A Chainlink-style price oracle that aggregates independent node reports with a robust median, rejects stale data, flags deviation outliers, and tracks node reputation.**

## What this is

Smart contracts on a blockchain are deterministic and sandboxed: they cannot fetch anything from the outside world (a stock price, an FX rate, the temperature). A **decentralized oracle** is the bridge that fills this gap. Instead of trusting one API, a set of independent oracle nodes each observe the same off-chain value and submit a signed report; an aggregator combines those reports into a single on-chain answer. This project is a faithful, minimal simulation of that aggregation layer, modelled on Chainlink's off-chain reporting (OCR) design, so you can see exactly *why* the median (not the mean) is the security-critical choice.

## How it works

Each round follows a fixed pipeline. Every node signs its report with HMAC-SHA256 over the tuple `(node_id, price, timestamp)` using a per-node secret drawn from a CSPRNG (an educational stand-in for the ECDSA signatures real oracle nodes use). The aggregator then:

1. **Signature check** - recompute each HMAC; drop any report with an unknown node or a signature that does not verify (using `hmac.compare_digest` to avoid timing leaks).
2. **Staleness check** - drop reports older than `max_staleness_s` (default 60s) so a lagging or replayed feed cannot poison the round.
3. **Reputation gate** - drop reports from nodes whose reputation has fallen below `min_reputation` (default 0.2).
4. **Quorum check** - require at least `min_reports` survivors (default 3), else return no answer.
5. **Median aggregate** - the answer is `statistics.median(prices)`.
6. **Deviation flag** - any report more than `deviation_bps` (default 200 bps = 2%) from the median is marked an outlier.
7. **Reputation update** - inliers gain reputation (+0.02), outliers lose it (-0.30), clamped to `[0.0, 1.0]`.

The key math is the **breakdown point of the median**: the median of `n` values only shifts once *more than half* of the reporters lie. So with an honest majority, a malicious minority reporting `$9000` or `$1` cannot move the answer at all — whereas the *mean* would be dragged arbitrarily far by a single liar. The demo proves both halves of this statement.

## Features

- Independent oracle nodes with per-node CSPRNG secrets and HMAC-signed reports.
- Robust **median** aggregation with a tamper-evident signature layer.
- **Staleness rejection** on a configurable freshness window.
- **Deviation / outlier flagging** in basis points relative to the median.
- **Reputation scoring**: honest nodes climb, deviant nodes fall and are eventually banned below a floor.
- **Quorum enforcement**: no answer is published without enough authentic, fresh reports.
- Narrated `demo.py` (honest round / minority attack / stale + forged) and an 11-case `unittest` suite, including a sanity test proving the same attack *would* wreck a naive mean.
- Pure Python standard library — no third-party dependencies.

## Tech stack

- **Python 3.9+** (developed on 3.13)
- Standard library only: `hashlib`, `hmac`, `secrets`, `statistics`, `dataclasses`, `unittest`

## Installation

```bash
git clone https://github.com/arpitgupta369/decentralized-oracle-simulator.git
cd decentralized-oracle-simulator
# No dependencies to install — Python 3.9+ standard library only.
python --version
```

## Usage

Run the narrated demo:

```bash
python demo.py
```

Expected output:

```
====================================================================
SCENARIO A: seven honest nodes report ETH/USD ~ 2000
====================================================================
  reports in : 7
  accepted   : 7
  MEDIAN     : 2000.90
  outliers   : []
  reputations: alice=1.00  bob=1.00  carol=1.00  dave=1.00  erin=1.00  frank=1.00  mallory=1.00

====================================================================
SCENARIO B: three of seven nodes LIE (report 9000 / 100)
====================================================================
  honest nodes : 4    malicious nodes : 3
  MEDIAN       : 2000.50   <- still ~2000, attack failed
  flagged liars: ['erin', 'frank', 'mallory']
  reputations: alice=1.00  bob=1.00  carol=1.00  dave=1.00  erin=0.70  frank=0.70  mallory=0.70

====================================================================
SCENARIO C: one stale report, one forged signature
====================================================================
  reports in    : 5
  MEDIAN        : 2000.00
  rejected stale: ['dave']
  rejected fake : ['erin']
  reputations: alice=1.00  bob=1.00  carol=1.00  dave=1.00  erin=0.70  frank=0.70  mallory=0.70

====================================================================
RESULT: median is robust; stale + forged reports are rejected.
====================================================================
```

Run the test suite:

```bash
python -m unittest -v test_oracle
```

Expected tail:

```
Ran 11 tests in 0.002s

OK
```

## Project structure

```
decentralized-oracle-simulator/
|-- oracle.py          # OracleNode, PriceReport, DecentralizedOracle aggregator
|-- demo.py            # narrated 3-scenario walkthrough (--demo entry point)
|-- test_oracle.py     # 11 unittest cases: signatures, median, staleness, reputation, quorum
|-- README.md
|-- LICENSE
|-- .gitignore
```

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT constant-time, and NOT suitable for production or for securing real funds.**

Deliberate simplifications you should understand before reusing any of it:

- Report authentication uses **HMAC-SHA256 with shared per-node secrets**, a documented stand-in for the **ECDSA public-key signatures** a real oracle network uses. HMAC requires the verifier to hold the node's secret; it demonstrates attribution and tamper-evidence only, not a real signature scheme.
- Timestamps, prices, and node identities are trusted as passed in the simulation — there is no real networking, no on-chain settlement, no Sybil resistance, and no economic staking/slashing.
- The reputation model is a simple additive toy, not a game-theoretically analyzed incentive mechanism.
- Parameters (2% deviation band, 60s staleness, 3-node quorum) are illustrative defaults, not tuned production values.

Use it to learn how oracle aggregation resists a lying minority — not to run one.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
