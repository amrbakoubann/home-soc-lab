"""
bridge/demo.py — self-contained demo of the PTLS → ECS bridge.

Builds a throwaway forensics.db with one BEACON verdict (the shape the TLS
Forensics Engine writes) and prints the ECS alert the bridge produces. No
VMs, no Elasticsearch, no engine import required.

    python bridge/demo.py
"""
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ptls_to_ecs as bridge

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

SAMPLE = dict(
    timestamp="2026-09-25T18:42:00+00:00", src_ip="10.10.10.20", dst_ip="10.10.10.50",
    src_port=51003, dst_port=443, sni="cdn-telemetry-7f3a.ru", ja4="t13d190800_9dc949149365_97f8aa674fd9",
    tls_version="TLS 1.3", cipher="TLS_AES_128_GCM_SHA256", ai_score=0.88, layer2_score=0.9123,
    entropy=3.9, duration=45.0, orig_bytes=200, resp_bytes=512, orig_pkts=6, resp_pkts=6,
    conn_state="S1", verdict="BEACON",
)


def main() -> int:
    db = Path(tempfile.mkdtemp()) / "forensics.db"
    conn = sqlite3.connect(db)
    conn.executescript(SCHEMA)
    cols = list(SAMPLE)
    conn.execute(
        f"INSERT INTO traffic_logs ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})",
        tuple(SAMPLE[c] for c in cols),
    )
    conn.commit()
    conn.close()

    row = bridge.fetch_rows(db, after_id=0)[0]
    print("── TLS Forensics Engine verdict (forensics.db row) ──")
    print(f"  {SAMPLE['verdict']}  {SAMPLE['sni']}  ja4={SAMPLE['ja4']}  layer2={SAMPLE['layer2_score']}")
    print("\n── ECS alert the SIEM receives ──")
    print(json.dumps(bridge.row_to_ecs(row), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
