import hashlib
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request  # pyright: ignore[reportMissingImports]

app = Flask(__name__)
MAX_VISITS = 25
DATABASE_PATH = Path(app.instance_path) / "visits.sqlite3"

MOBILE_USER_AGENT = re.compile(r"Android|iPhone|iPad|iPod|Mobile", re.IGNORECASE)
DESKTOP_PLATFORM = re.compile(
    r"Win32|Win64|Windows|MacIntel|Linux x86_64|Linux arm64",
    re.IGNORECASE,
)
DESKTOP_RENDERER = re.compile(
    r"NVIDIA|GeForce|Radeon|AMD|Intel|Direct3D|D3D|Quadro|RTX|GTX|Iris|UHD Graphics",
    re.IGNORECASE,
)


@contextmanager
def database_connection():
    database_path = Path(app.config.get("DATABASE_PATH", DATABASE_PATH))
    database_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS visits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                comparison_key TEXT NOT NULL,
                visitor_id TEXT NOT NULL,
                visitor_hash TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                signals_json TEXT NOT NULL,
                anomalies_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS visits_comparison_key_id "
            "ON visits (comparison_key, id)"
        )
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def valid_comparison_code(code):
    return isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_-]{12,128}", code) is not None


def comparison_key(code):
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def detect_anomalies(user_agent, signals, previous_visit=None):
    anomalies = []
    is_mobile = MOBILE_USER_AGENT.search(user_agent) is not None
    platform = str(signals.get("platform", ""))
    renderer = str(signals.get("webglRenderer", ""))

    if is_mobile and DESKTOP_PLATFORM.search(platform):
        anomalies.append("Mobile User-Agent conflicts with the reported desktop platform.")
    if is_mobile and DESKTOP_RENDERER.search(renderer):
        anomalies.append("Mobile User-Agent conflicts with the reported desktop-class WebGL renderer.")

    if previous_visit is not None:
        previous_is_mobile = MOBILE_USER_AGENT.search(previous_visit["user_agent"]) is not None
        previous_renderer = previous_visit["signals"].get("webglRenderer")
        if (
            is_mobile
            and not previous_is_mobile
            and renderer
            and renderer != "unknown"
            and renderer == previous_renderer
        ):
            anomalies.append(
                "User-Agent changed to mobile while the WebGL renderer stayed unchanged."
            )

    return anomalies


def serialize_visit(row):
    return {
        "record_id": row["id"],
        "visitor_id": row["visitor_id"],
        "visitor_hash": row["visitor_hash"],
        "ip_address": row["ip_address"],
        "user_agent": row["user_agent"],
        "signals": json.loads(row["signals_json"]),
        "anomalies": json.loads(row["anomalies_json"]),
        "created_at": row["created_at"],
    }


def get_visits(key):
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM visits WHERE comparison_key = ? ORDER BY id DESC",
            (key,),
        ).fetchall()
    return [serialize_visit(row) for row in rows]


def read_payload():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, (jsonify({"error": "A JSON object is required."}), 400)

    code = payload.get("comparison_code")
    if not valid_comparison_code(code):
        return None, (
            jsonify({"error": "A comparison code must be 12-128 letters, digits, underscores, or hyphens."}),
            400,
        )
    return payload, None


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/fingerprint")
def fingerprint():
    payload, error = read_payload()
    if error is not None:
        return error

    fingerprint_hash = payload.get("fingerprint_hash")
    signals = payload.get("signals")
    if (
        not isinstance(fingerprint_hash, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint_hash) is None
        or not isinstance(signals, dict)
    ):
        return jsonify({"error": "A valid fingerprint hash and signals are required."}), 400

    key = comparison_key(payload["comparison_code"])
    user_agent = request.headers.get("User-Agent", "unknown")
    ip_address = request.remote_addr or "unknown"
    visitor_id = fingerprint_hash[:12]

    with database_connection() as connection:
        previous_row = connection.execute(
            "SELECT * FROM visits WHERE comparison_key = ? ORDER BY id DESC LIMIT 1",
            (key,),
        ).fetchone()
        previous_visit = serialize_visit(previous_row) if previous_row else None
        anomalies = detect_anomalies(user_agent, signals, previous_visit)
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        connection.execute(
            """
            INSERT INTO visits (
                comparison_key, visitor_id, visitor_hash, ip_address,
                user_agent, signals_json, anomalies_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                key,
                visitor_id,
                fingerprint_hash,
                ip_address,
                user_agent,
                json.dumps(signals, separators=(",", ":")),
                json.dumps(anomalies),
                created_at,
            ),
        )
        connection.execute(
            """
            DELETE FROM visits
            WHERE comparison_key = ?
              AND id NOT IN (
                  SELECT id FROM visits
                  WHERE comparison_key = ?
                  ORDER BY id DESC
                  LIMIT ?
              )
            """,
            (key, key, MAX_VISITS),
        )
        rows = connection.execute(
            "SELECT * FROM visits WHERE comparison_key = ? ORDER BY id DESC",
            (key,),
        ).fetchall()

    return jsonify(
        {
            "current_visit": {
                "record_id": rows[0]["id"],
                "visitor_id": visitor_id,
                "visitor_hash": fingerprint_hash,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "signals": signals,
                "anomalies": anomalies,
                "created_at": created_at,
            },
            "visits": [serialize_visit(row) for row in rows],
        }
    )


@app.post("/api/visits")
def visit_history():
    payload, error = read_payload()
    if error is not None:
        return error

    return jsonify({"visits": get_visits(comparison_key(payload["comparison_code"]))})


if __name__ == "__main__":
    app.run()
