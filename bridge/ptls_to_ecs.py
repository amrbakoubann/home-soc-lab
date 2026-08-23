"""
ptls_to_ecs.py  —  Passive TLS Forensics Engine  →  SIEM alert bridge.

The TLS Forensics Engine (separate project) writes per-flow and per-window
verdicts into a SQLite database, `forensics.db`, table `traffic_logs`. This
bridge turns those verdicts into Elastic Common Schema (ECS) alert documents
so the research detector shows up in the SOC console next to the endpoint
(Sysmon / Windows) detections — one queue, one triage workflow.

Design goals
------------
* **No coupling.** The bridge does not import the engine. It reads the DB by
  path, so the two projects stay independent and version on their own.
* **No new dependencies.** sqlite3 + json + urllib + argparse, all stdlib.
  It runs anywhere Python 3.9+ runs, including the sensor VM.
* **Idempotent.** A high-water mark (last shipped row id) is persisted to a
  small JSON state file, so re-running never double-ships an alert.
* **Three sinks.** `--stdout` (NDJSON for inspection), `--bulk-file` (an
  Elasticsearch _bulk payload you can curl), and `--elasticsearch URL`
  (POST straight to the _bulk API).

Expected `traffic_logs` columns (see the engine's db_manager.py):
    id, timestamp, src_ip, dst_ip, src_port, dst_port, sni, ja4,
    tls_version, cipher, ai_score, layer2_score, entropy,
    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
    conn_state, verdict            -- verdict in {BENIGN, SUSPICIOUS, BEACON}

Usage
-----
    # Inspect what would ship, no SIEM needed:
    python ptls_to_ecs.py --db forensics.db --stdout

    # Write an Elasticsearch _bulk file:
    python ptls_to_ecs.py --db forensics.db --bulk-file alerts.ndjson

    # Ship to Elasticsearch (auth via env: ES_API_KEY, or ES_USER/ES_PASS):
    python ptls_to_ecs.py --db forensics.db \
        --elasticsearch https://siem01:9200 --index ptls-alerts
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sqlite3
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

# --------------------------------------------------------------------------
# Verdict → alert metadata. Only these verdicts become alerts; BENIGN flows
# are the overwhelming majority and are deliberately not shipped.
# --------------------------------------------------------------------------
SEVERITY = {"SUSPICIOUS": 47, "BEACON": 90}          # ECS event.severity 0-100
ACTION = {
    "SUSPICIOUS": "tls-flow-flagged",
    "BEACON": "tls-beacon-confirmed",
}
SHIP_VERDICTS = ("SUSPICIOUS", "BEACON")

# MITRE ATT&CK mapping. Encrypted C2 over a web protocol with periodic
# beaconing is Application Layer Protocol: Web Protocols (T1071.001) carried
# over an Encrypted Channel (T1573.002).
THREAT = [
    {
        "framework": "MITRE ATT&CK",
        "tactic": {"id": "TA0011", "name": "Command and Control",
                   "reference": "https://attack.mitre.org/tactics/TA0011/"},
        "technique": {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols",
                      "reference": "https://attack.mitre.org/techniques/T1071/001/"},
    },
    {
        "framework": "MITRE ATT&CK",
        "tactic": {"id": "TA0011", "name": "Command and Control",
                   "reference": "https://attack.mitre.org/tactics/TA0011/"},
        "technique": {"id": "T1573.002", "name": "Encrypted Channel: Asymmetric Cryptography",
                      "reference": "https://attack.mitre.org/techniques/T1573/002/"},
    },
]

OBSERVER = {"vendor": "Passive TLS Forensics Engine", "type": "ndr", "product": "ptls"}


# --------------------------------------------------------------------------
# State (high-water mark)
# --------------------------------------------------------------------------
def load_state(path: Path) -> int:
    """Return the last shipped row id, or 0 if there is no state yet."""
    try:
        return int(json.loads(path.read_text())["last_id"])
    except (FileNotFoundError, KeyError, ValueError, json.JSONDecodeError):
        return 0


def save_state(path: Path, last_id: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"last_id": int(last_id)}))


# --------------------------------------------------------------------------
# Read
# --------------------------------------------------------------------------
def fetch_rows(db_path: str | Path, after_id: int,
               verdicts: Iterable[str] = SHIP_VERDICTS) -> list[sqlite3.Row]:
    """Rows newer than `after_id` whose verdict is one we ship, oldest first."""
    verdicts = tuple(verdicts)
    placeholders = ", ".join("?" for _ in verdicts)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(
            f"""SELECT * FROM traffic_logs
                 WHERE id > ? AND verdict IN ({placeholders})
                 ORDER BY id ASC""",
            (after_id, *verdicts),
        ).fetchall()
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Map  (row -> ECS document)
# --------------------------------------------------------------------------
def _iso(ts: Any) -> str:
    """Normalize the engine's timestamp to RFC3339/ISO8601 UTC for @timestamp."""
    if ts is None:
        return datetime.now(timezone.utc).isoformat()
    s = str(ts)
    # Zeek/engine may already emit ISO; accept a float epoch too.
    try:
        return datetime.fromtimestamp(float(s), tz=timezone.utc).isoformat()
    except (ValueError, OSError):
        return s


def row_to_ecs(row: sqlite3.Row) -> dict[str, Any]:
    """Map one traffic_logs row to an ECS alert document."""
    d = dict(row)
    verdict = (d.get("verdict") or "SUSPICIOUS").upper()

    doc: dict[str, Any] = {
        "@timestamp": _iso(d.get("timestamp")),
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "alert",
            "category": ["network", "intrusion_detection"],
            "type": ["connection", "info"],
            "action": ACTION.get(verdict, "tls-flow-flagged"),
            "dataset": "ptls.alerts",
            "module": "ptls",
            "provider": "passive-tls-forensics-engine",
            "severity": SEVERITY.get(verdict, 47),
            "risk_score": round(float(d.get("layer2_score") or d.get("ai_score") or 0.0) * 100, 1),
        },
        "observer": dict(OBSERVER),
        "network": {"protocol": "tls", "transport": "tcp"},
        "source": {"ip": d.get("src_ip"), "port": d.get("src_port")},
        "destination": {"ip": d.get("dst_ip"), "port": d.get("dst_port")},
        "tls": {
            "version": d.get("tls_version"),
            "client": {"ja4": d.get("ja4"), "server_name": d.get("sni")},
            "cipher": d.get("cipher"),
        },
        "threat": THREAT,
        "rule": {
            "name": f"PTLS {verdict.title()} TLS flow",
            "author": ["Amr Bakouban"],
            "description": (
                "Two-stage passive TLS detector (XGBoost per-flow + LSTM "
                "beacon window) flagged this encrypted flow without TLS "
                "interception."
            ),
        },
        # Namespaced engine outputs — keep them out of ECS core fields so the
        # detector's internals are queryable but never collide with the schema.
        "ptls": {
            "verdict": verdict,
            "layer1_score": d.get("ai_score"),
            "layer2_score": d.get("layer2_score"),
            "sni_entropy": d.get("entropy"),
            "flow": {
                "duration": d.get("duration"),
                "orig_bytes": d.get("orig_bytes"),
                "resp_bytes": d.get("resp_bytes"),
                "orig_pkts": d.get("orig_pkts"),
                "resp_pkts": d.get("resp_pkts"),
                "conn_state": d.get("conn_state"),
            },
            "source_row_id": d.get("id"),
        },
    }
    if d.get("sni"):
        doc["server"] = {"domain": d["sni"]}
        doc["url"] = {"domain": d["sni"]}
    # Prune Nones so the SIEM index mapping stays clean.
    return _prune(doc)


def _prune(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _prune(v) for k, v in obj.items() if v is not None and _prune(v) != {}}
    if isinstance(obj, list):
        return [_prune(v) for v in obj]
    return obj


def rows_to_ecs(rows: Iterable[sqlite3.Row]) -> Iterator[dict[str, Any]]:
    for r in rows:
        yield row_to_ecs(r)


# --------------------------------------------------------------------------
# Sinks
# --------------------------------------------------------------------------
def to_bulk_ndjson(docs: Iterable[dict[str, Any]], index: str) -> str:
    """Elasticsearch _bulk body: an action line + a source line per doc."""
    lines: list[str] = []
    for doc in docs:
        lines.append(json.dumps({"create": {"_index": index}}))
        lines.append(json.dumps(doc))
    return "\n".join(lines) + ("\n" if lines else "")


def post_bulk(es_url: str, index: str, body: str, verify: bool = True) -> tuple[int, str]:
    """POST a _bulk body to Elasticsearch. Auth from ES_API_KEY or ES_USER/ES_PASS."""
    url = es_url.rstrip("/") + "/_bulk"
    req = urllib.request.Request(
        url, data=body.encode("utf-8"), method="POST",
        headers={"Content-Type": "application/x-ndjson"},
    )
    api_key = os.environ.get("ES_API_KEY")
    user, pw = os.environ.get("ES_USER"), os.environ.get("ES_PASS")
    if api_key:
        req.add_header("Authorization", f"ApiKey {api_key}")
    elif user and pw:
        token = base64.b64encode(f"{user}:{pw}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")

    ctx = None
    if not verify:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", required=True, help="Path to the engine's forensics.db")
    p.add_argument("--state", default="ptls_bridge_state.json",
                   help="High-water-mark state file (default: ./ptls_bridge_state.json)")
    p.add_argument("--index", default="ptls-alerts", help="Target index name")
    p.add_argument("--verdicts", default=",".join(SHIP_VERDICTS),
                   help="Comma-separated verdicts to ship (default: SUSPICIOUS,BEACON)")
    sink = p.add_mutually_exclusive_group(required=True)
    sink.add_argument("--stdout", action="store_true", help="Print NDJSON docs to stdout")
    sink.add_argument("--bulk-file", metavar="PATH", help="Write an ES _bulk file")
    sink.add_argument("--elasticsearch", metavar="URL", help="POST to this ES cluster")
    p.add_argument("--no-verify-tls", action="store_true",
                   help="Skip TLS verification (lab self-signed certs only)")
    p.add_argument("--dry-run", action="store_true",
                   help="Do everything except advance the state file")
    args = p.parse_args(argv)

    state_path = Path(args.state)
    last_id = load_state(state_path)
    verdicts = tuple(v.strip().upper() for v in args.verdicts.split(",") if v.strip())

    rows = fetch_rows(args.db, last_id, verdicts)
    if not rows:
        print(f"[ptls-bridge] nothing new after id={last_id}", file=sys.stderr)
        return 0

    docs = list(rows_to_ecs(rows))
    max_id = max(int(r["id"]) for r in rows)

    if args.stdout:
        for doc in docs:
            print(json.dumps(doc))
    elif args.bulk_file:
        Path(args.bulk_file).write_text(to_bulk_ndjson(docs, args.index))
        print(f"[ptls-bridge] wrote {len(docs)} alerts to {args.bulk_file}", file=sys.stderr)
    else:  # --elasticsearch
        status, resp = post_bulk(args.elasticsearch, args.index,
                                 to_bulk_ndjson(docs, args.index),
                                 verify=not args.no_verify_tls)
        ok = 200 <= status < 300 and '"errors":true' not in resp
        print(f"[ptls-bridge] POST _bulk → HTTP {status} "
              f"({'ok' if ok else 'errors — check response'})", file=sys.stderr)
        if not ok:
            print(resp[:2000], file=sys.stderr)
            return 1

    if not args.dry_run:
        save_state(state_path, max_id)
        print(f"[ptls-bridge] shipped {len(docs)} alerts, state advanced to id={max_id}",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
