from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path

import requests
import websockets
from cryptography.hazmat.primitives import serialization

from crypto_utils import (
    b64e,
    decrypt_with_identity,
    encrypt_for_recipient,
    generate_identity_keypair,
)

HTTP = os.environ.get("E2EE_HTTP", "http://127.0.0.1:8000")
WS = os.environ.get("E2EE_WS", "ws://127.0.0.1:8000/ws")

KEY_DIR = Path(os.path.expanduser("~/.e2ee_chat/keys"))
KEY_DIR.mkdir(parents=True, exist_ok=True)


async def ainput(prompt: str) -> str:
    # keep receiver printing while user types
    return await asyncio.to_thread(input, prompt)


def load_or_create_identity(handle: str):
    """
    Persist one identity private key per handle.
    If you delete this file, you become a "new identity" and old messages won't decrypt.
    """
    key_path = KEY_DIR / f"{handle}.pem"

    if key_path.exists():
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        return priv, priv.public_key()

    priv, pub = generate_identity_keypair()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(pem)
    return priv, pub


def try_register(handle: str, password: str, pubkey_b64: str) -> None:
    r = requests.post(
        f"{HTTP}/register",
        json={"handle": handle, "password": password, "pubkey": pubkey_b64},
        timeout=10,
    )
    if r.status_code == 200:
        print("Registered.")
        return
    if r.status_code == 400 and "exists" in r.text.lower():
        print("Already registered.")
        return
    raise RuntimeError(f"Register failed: {r.status_code} {r.text}")


def login(handle: str, password: str) -> str:
    r = requests.post(
        f"{HTTP}/login",
        json={"handle": handle, "password": password},
        timeout=10,
    )
    if r.status_code != 200:
        raise RuntimeError(f"Login failed: {r.status_code} {r.text}")
    return r.json()["token"]


def get_pubkey(handle: str) -> str:
    r = requests.get(f"{HTTP}/keys/{handle}", timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f"User not found: {handle}")
    return r.json()["pubkey"]


async def main():
    handle = (await ainput("Handle: ")).strip()
    password = (await ainput("Password: ")).strip()

    priv, pub = load_or_create_identity(handle)
    pubkey_b64 = b64e(pub.public_bytes_raw())

    try:
        try_register(handle, password, pubkey_b64)
        token = login(handle, password)
    except Exception as e:
        print(e)
        return

    print("Authenticated. Connecting...\n")

    async with websockets.connect(f"{WS}?token={token}") as ws:
        async def receiver():
            while True:
                data = json.loads(await ws.recv())

                if data.get("type") == "error":
                    print(f"\n[server] {data.get('message')}\n")
                    continue

                if data.get("type") != "msg":
                    continue

                msg_id = data["id"]
                sender = data["from"]

                try:
                    pt = decrypt_with_identity(
                        priv,
                        data["eph_pub"],
                        data["nonce"],
                        data["ciphertext"],
                    )
                    print(f"\n{sender}: {pt.decode('utf-8', errors='replace')}\n")
                    await ws.send(json.dumps({"type": "ack", "id": msg_id}))
                except Exception as e:
                    print(f"\n[decrypt failed] from {sender} msg={msg_id}: {e}\n")

        recv_task = asyncio.create_task(receiver())

        try:
            while True:
                to = (await ainput("Send to: ")).strip()
                if not to:
                    continue
                text = await ainput("Message: ")

                try:
                    recipient_pub = get_pubkey(to)
                except Exception as e:
                    print(e)
                    continue

                env = encrypt_for_recipient(recipient_pub, text.encode("utf-8"))
                msg_id = str(uuid.uuid4())

                await ws.send(
                    json.dumps(
                        {
                            "type": "msg",
                            "id": msg_id,
                            "to": to,
                            "eph_pub": env.eph_pub_b64,
                            "nonce": env.nonce_b64,
                            "ciphertext": env.ciphertext_b64,
                        }
                    )
                )
        finally:
            recv_task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
