from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass
from typing import Dict, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from jose import JWTError, jwt


# ----------------------------
# Config
# ----------------------------

@dataclass(frozen=True)
class Settings:
    secret: str = os.environ.get("E2EE_SECRET", "dev-secret-change-me")
    algo: str = "HS256"
    token_ttl_seconds: int = 3600
    db_path: str = os.environ.get("E2EE_DB", "chat.db")

    pbkdf2_iters: int = 200_000
    pbkdf2_salt_len: int = 16


S = Settings()


# ----------------------------
# App + in-memory presence
# ----------------------------

app = FastAPI()
online: Dict[str, WebSocket] = {}


# ----------------------------
# Database
# ----------------------------

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(S.db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                handle TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                pubkey_b64 TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                to_handle TEXT NOT NULL,
                from_handle TEXT NOT NULL,
                eph_pub_b64 TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.commit()


@app.on_event("startup")
def _startup() -> None:
    init_db()


# ----------------------------
# Password hashing (PBKDF2)
# Format: pbkdf2_sha256$iters$salt_b64$dk_b64
# ----------------------------

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def hash_password(password: str) -> str:
    salt = os.urandom(S.pbkdf2_salt_len)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, S.pbkdf2_iters, dklen=32)
    return f"pbkdf2_sha256${S.pbkdf2_iters}${_b64e(salt)}${_b64e(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_s, salt_b64, dk_b64 = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = _b64d(salt_b64)
        expected = _b64d(dk_b64)
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=len(expected))
        return hmac.compare_digest(got, expected)
    except Exception:
        return False


# ----------------------------
# JWT auth
# ----------------------------

def issue_token(handle: str) -> str:
    now = int(time.time())
    payload = {"sub": handle, "iat": now, "exp": now + S.token_ttl_seconds}
    return jwt.encode(payload, S.secret, algorithm=S.algo)


def require_token(token: Optional[str]) -> str:
    if not token:
        raise HTTPException(401, "Missing token")
    try:
        payload = jwt.decode(token, S.secret, algorithms=[S.algo])
        sub = payload.get("sub")
        if not sub:
            raise HTTPException(401, "Invalid token")
        return sub
    except JWTError:
        raise HTTPException(401, "Invalid token")


# ----------------------------
# HTTP API
# ----------------------------

@app.post("/register")
async def register(data: dict):
    handle = (data.get("handle") or "").strip()
    password = data.get("password") or ""
    pubkey_b64 = data.get("pubkey") or ""

    if not handle or not password or not pubkey_b64:
        raise HTTPException(400, "Missing fields")

    with get_db() as conn:
        exists = conn.execute("SELECT 1 FROM users WHERE handle = ?", (handle,)).fetchone()
        if exists:
            raise HTTPException(400, "User exists")

        conn.execute(
            "INSERT INTO users(handle, password_hash, pubkey_b64, created_at) VALUES (?,?,?,?)",
            (handle, hash_password(password), pubkey_b64, int(time.time())),
        )
        conn.commit()

    return {"ok": True}


@app.post("/login")
async def login(data: dict):
    handle = (data.get("handle") or "").strip()
    password = data.get("password") or ""

    with get_db() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE handle = ?", (handle,)).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            raise HTTPException(401, "Bad credentials")

    return {"token": issue_token(handle)}


@app.get("/keys/{handle}")
async def keys(handle: str):
    with get_db() as conn:
        row = conn.execute("SELECT pubkey_b64 FROM users WHERE handle = ?", (handle,)).fetchone()
        if not row:
            raise HTTPException(404, "User not found")
        return {"pubkey": row["pubkey_b64"]}


# ----------------------------
# Offline message storage
# ----------------------------

def persist_message(
    msg_id: str,
    to_handle: str,
    from_handle: str,
    eph_pub_b64: str,
    nonce_b64: str,
    ciphertext_b64: str,
) -> None:
    with get_db() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO messages(id, to_handle, from_handle, eph_pub_b64, nonce_b64, ciphertext_b64, created_at)
            VALUES (?,?,?,?,?,?,?)
            """,
            (msg_id, to_handle, from_handle, eph_pub_b64, nonce_b64, ciphertext_b64, int(time.time())),
        )
        conn.commit()


def pending_messages(to_handle: str) -> list[dict]:
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM messages WHERE to_handle = ? ORDER BY created_at ASC",
            (to_handle,),
        ).fetchall()
        return [dict(r) for r in rows]


def delete_message(msg_id: str) -> None:
    with get_db() as conn:
        conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
        conn.commit()


def ensure_user_exists(handle: str) -> bool:
    with get_db() as conn:
        return conn.execute("SELECT 1 FROM users WHERE handle = ?", (handle,)).fetchone() is not None


# ----------------------------
# WebSocket
# Protocol:
#   Client -> Server:
#     {"type":"msg","id":"uuid","to":"bob","eph_pub":"...","nonce":"...","ciphertext":"..."}
#     {"type":"ack","id":"uuid"}
#
#   Server -> Client:
#     {"type":"msg","id":"uuid","from":"alice","to":"bob","eph_pub":"...","nonce":"...","ciphertext":"...","created_at":...}
# ----------------------------

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()

    token = ws.query_params.get("token")
    try:
        user = require_token(token)
    except HTTPException:
        await ws.close(code=1008)
        return

    online[user] = ws

    # deliver pending messages
    for m in pending_messages(user):
        await ws.send_json(
            {
                "type": "msg",
                "id": m["id"],
                "from": m["from_handle"],
                "to": m["to_handle"],
                "eph_pub": m["eph_pub_b64"],
                "nonce": m["nonce_b64"],
                "ciphertext": m["ciphertext_b64"],
                "created_at": m["created_at"],
            }
        )

    try:
        while True:
            data = await ws.receive_json()
            mtype = data.get("type")

            if mtype == "ack":
                msg_id = data.get("id")
                if msg_id:
                    delete_message(msg_id)
                continue

            if mtype != "msg":
                continue

            msg_id = data.get("id") or str(uuid.uuid4())
            to_handle = (data.get("to") or "").strip()
            eph_pub = data.get("eph_pub") or ""
            nonce = data.get("nonce") or ""
            ciphertext = data.get("ciphertext") or ""

            if not to_handle or not eph_pub or not nonce or not ciphertext:
                continue

            if not ensure_user_exists(to_handle):
                await ws.send_json({"type": "error", "message": f"Unknown user: {to_handle}"})
                continue

            # store first (reliable offline)
            persist_message(msg_id, to_handle, user, eph_pub, nonce, ciphertext)

            payload = {
                "type": "msg",
                "id": msg_id,
                "from": user,      # authoritative sender
                "to": to_handle,
                "eph_pub": eph_pub,
                "nonce": nonce,
                "ciphertext": ciphertext,
                "created_at": int(time.time()),
            }

            peer = online.get(to_handle)
            if peer:
                try:
                    await peer.send_json(payload)
                except Exception:
                    online.pop(to_handle, None)

    except WebSocketDisconnect:
        pass
    finally:
        if online.get(user) is ws:
            online.pop(user, None)
