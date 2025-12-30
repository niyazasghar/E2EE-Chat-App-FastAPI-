from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PROTO_INFO = b"e2ee-chat-v1"


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("utf-8")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("utf-8"))


@dataclass(frozen=True)
class Envelope:
    eph_pub_b64: str
    nonce_b64: str
    ciphertext_b64: str


def generate_identity_keypair() -> Tuple[X25519PrivateKey, X25519PublicKey]:
    priv = X25519PrivateKey.generate()
    return priv, priv.public_key()


def derive_aead_key(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=PROTO_INFO,
    ).derive(shared_secret)


def encrypt_for_recipient(recipient_pub_b64: str, plaintext: bytes) -> Envelope:
    """
    Per-message encryption:
    - ephemeral sender keypair
    - X25519 shared secret (eph_priv x recipient_pub)
    - HKDF -> AES-GCM key
    """
    recipient_pub = X25519PublicKey.from_public_bytes(b64d(recipient_pub_b64))

    eph_priv = X25519PrivateKey.generate()
    eph_pub = eph_priv.public_key()

    shared = eph_priv.exchange(recipient_pub)
    key = derive_aead_key(shared)

    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext, None)

    return Envelope(
        eph_pub_b64=b64e(eph_pub.public_bytes_raw()),
        nonce_b64=b64e(nonce),
        ciphertext_b64=b64e(ct),
    )


def decrypt_with_identity(
    identity_priv: X25519PrivateKey,
    eph_pub_b64: str,
    nonce_b64: str,
    ciphertext_b64: str,
) -> bytes:
    eph_pub = X25519PublicKey.from_public_bytes(b64d(eph_pub_b64))
    shared = identity_priv.exchange(eph_pub)
    key = derive_aead_key(shared)

    aes = AESGCM(key)
    return aes.decrypt(b64d(nonce_b64), b64d(ciphertext_b64), None)
