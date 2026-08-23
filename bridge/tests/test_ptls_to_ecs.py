"""
Tests for the PTLS → ECS bridge. These run with no VMs and no Elasticsearch:
they build a throwaway SQLite DB with the same schema the engine writes, run
the mapper and sinks, and assert the ECS contract holds.

    pytest bridge/tests/
"""
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ptls_to_ecs as bridge  # noqa: E402

# Minimal copy of the engine's schema so the test is self-contained and does
# not import the thesis project.
SCHEMA = """
CREATE TABLE traffic_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
    sni TEXT, ja4 TEXT, tls_version TEXT, cipher TEXT,
    ai_score REAL, layer2_score REAL, entropy REAL,
    duration REAL, orig_bytes INTEGER, resp_bytes INTEGER,
    orig_pkts INTEGER, resp_pkts INTEGER, conn_state TEXT, verdict TEXT
);
"""

ROWS = [
    # benign — must NOT ship
    dict(timestamp="2026-09-10T14:00:00+00:00", src_ip="10.10.10.20", dst_ip="10.10.10.50",
         src_port=51001, dst_port=443, sni="api.github.com", ja4="t13d1516h2_a_b",
         tls_version="TLS 1.3", cipher="AES128", ai_score=0.12, layer2_score=None,
         entropy=2.9, duration=0.3, orig_bytes=800, resp_bytes=4200, orig_pkts=8,
         resp_pkts=10, conn_state="SF", verdict="BENIGN"),
    # suspicious — ships
    dict(timestamp="2026-09-10T14:01:00+00:00", src_ip="10.10.10.20", dst_ip="10.10.10.50",
         src_port=51002, dst_port=443, sni="8fj3kxzq7mpwqrv.ru", ja4="t12d0000h1_x_y",
         tls_version="TLS 1.2", cipher="AES128-CBC", ai_score=0.88, layer2_score=None,
         entropy=3.9, duration=44.9, orig_bytes=200, resp_bytes=512, orig_pkts=6,
         resp_pkts=6, conn_state="S1", verdict="SUSPICIOUS"),
    # beacon — ships, highest severity
    dict(timestamp="2026-09-10T14:02:00+00:00", src_ip="10.10.10.20", dst_ip="10.10.10.50",
         src_port=51003, dst_port=443, sni="8fj3kxzq7mpwqrv.ru", ja4="t12d0000h1_x_y",
         tls_version="TLS 1.2", cipher="AES128-CBC", ai_score=0.91, layer2_score=0.9123,
         entropy=3.9, duration=45.0, orig_bytes=200, resp_bytes=512, orig_pkts=6,
         resp_pkts=6, conn_state="S1", verdict="BEACON"),
]


def make_db(tmp_path) -> Path:
    db = tmp_path / "forensics.db"
    conn = sqlite3.connect(db)
    conn.executescript(SCHEMA)
    cols = list(ROWS[0].keys())
    conn.executemany(
        f"INSERT INTO traffic_logs ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})",
        [tuple(r[c] for c in cols) for r in ROWS],
    )
    conn.commit()
    conn.close()
    return db


def test_only_alerting_verdicts_ship(tmp_path):
    db = make_db(tmp_path)
    rows = bridge.fetch_rows(db, after_id=0)
    verdicts = {r["verdict"] for r in rows}
    assert verdicts == {"SUSPICIOUS", "BEACON"}, "benign flows must not ship"
    assert len(rows) == 2


def test_ecs_contract(tmp_path):
    db = make_db(tmp_path)
    beacon = [r for r in bridge.fetch_rows(db, 0) if r["verdict"] == "BEACON"][0]
    doc = bridge.row_to_ecs(beacon)

    assert doc["event"]["kind"] == "alert"
    assert doc["event"]["dataset"] == "ptls.alerts"
    assert doc["event"]["severity"] == bridge.SEVERITY["BEACON"]
    assert doc["source"]["ip"] == "10.10.10.20"
    assert doc["destination"]["port"] == 443
    assert doc["network"]["protocol"] == "tls"
    assert doc["tls"]["client"]["ja4"] == "t12d0000h1_x_y"
    assert doc["tls"]["client"]["server_name"] == "8fj3kxzq7mpwqrv.ru"
    assert doc["ptls"]["layer2_score"] == 0.9123
    assert doc["ptls"]["verdict"] == "BEACON"
    # ATT&CK mapping present and correct
    tids = {t["technique"]["id"] for t in doc["threat"]}
    assert {"T1071.001", "T1573.002"} <= tids


def test_none_fields_pruned(tmp_path):
    db = make_db(tmp_path)
    susp = [r for r in bridge.fetch_rows(db, 0) if r["verdict"] == "SUSPICIOUS"][0]
    doc = bridge.row_to_ecs(susp)
    # SUSPICIOUS row has layer2_score = None; it must be absent, not null.
    assert "layer2_score" not in doc["ptls"]


def test_bulk_ndjson_shape(tmp_path):
    db = make_db(tmp_path)
    docs = list(bridge.rows_to_ecs(bridge.fetch_rows(db, 0)))
    body = bridge.to_bulk_ndjson(docs, index="ptls-alerts")
    lines = body.strip().split("\n")
    assert len(lines) == 2 * len(docs), "each doc needs an action line + a source line"
    action = json.loads(lines[0])
    assert action["create"]["_index"] == "ptls-alerts"
    json.loads(lines[1])  # source line must be valid JSON


def test_high_water_mark_is_idempotent(tmp_path):
    db = make_db(tmp_path)
    state = tmp_path / "state.json"

    rc = bridge.main(["--db", str(db), "--state", str(state), "--stdout"])
    assert rc == 0
    first = bridge.load_state(state)
    assert first == 3  # last row id

    # Second run: nothing new, state unchanged.
    rc = bridge.main(["--db", str(db), "--state", str(state), "--stdout"])
    assert rc == 0
    assert bridge.load_state(state) == 3


def test_epoch_timestamp_normalized(tmp_path):
    row = {k: None for k in
           ("id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "sni",
            "ja4", "tls_version", "cipher", "ai_score", "layer2_score", "entropy",
            "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
            "conn_state", "verdict")}
    row["timestamp"] = 1757512800.0  # epoch float, as Zeek can emit
    row["verdict"] = "BEACON"
    doc = bridge.row_to_ecs(row)
    assert doc["@timestamp"].startswith("2025-") or doc["@timestamp"].endswith("+00:00")
