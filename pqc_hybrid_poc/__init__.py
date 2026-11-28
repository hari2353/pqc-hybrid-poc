"""Hybrid post-quantum encryption POC.

Construction:
- X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM
- ML-DSA-65 signatures over the envelope header

This is a demonstration, not production cryptography.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = "pqc-hybrid-poc-v1"
SIGN_PREFIX = b"pqc-hybrid-poc:v1:sign:"
KDF_PREFIX = b"pqc-hybrid-poc:v1:kdf:"
TRANSCRIPT_PREFIX = b"pqc-hybrid-poc:v1:transcript:"


class PQCError(Exception):
    """Base error for this POC."""


class DecryptionError(PQCError):
    """The envelope could not be decrypted."""


class SignatureError(PQCError):
    """The envelope signature is invalid."""


@dataclass(frozen=True)
class RecipientPublicKey:
    x25519: bytes
    mlkem: bytes


@dataclass(frozen=True)
class RecipientPrivateKey:
    x25519: x25519.X25519PrivateKey
    mlkem: mlkem.MLKEM768PrivateKey
    public_key: RecipientPublicKey


@dataclass(frozen=True)
class SignerKeypair:
    private_key: mldsa.MLDSA65PrivateKey
    public_key: mldsa.MLDSA65PublicKey


@dataclass(frozen=True)
class Envelope:
    ephemeral_x25519_public: bytes
    mlkem_ciphertext: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes
    signer_public_key: bytes
    context: bytes
    version: str = VERSION

    def header(self) -> dict[str, str]:
        return {
            "v": self.version,
            "context": _b64e(self.context),
            "epk": _b64e(self.ephemeral_x25519_public),
            "mlkem_ct": _b64e(self.mlkem_ciphertext),
            "nonce": _b64e(self.nonce),
            "ct": _b64e(self.ciphertext),
            "signer_pk": _b64e(self.signer_public_key),
        }

    def header_bytes(self) -> bytes:
        return _canonical_json(self.header())

    def to_bytes(self) -> bytes:
        payload = self.header()
        payload["sig"] = _b64e(self.signature)
        return _canonical_json(payload)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Envelope":
        try:
            payload = json.loads(data.decode("utf-8"))
            version = payload["v"]
            if version != VERSION:
                raise PQCError(f"unsupported envelope version: {version!r}")
            return cls(
                ephemeral_x25519_public=_b64d(payload["epk"]),
                mlkem_ciphertext=_b64d(payload["mlkem_ct"]),
                nonce=_b64d(payload["nonce"]),
                ciphertext=_b64d(payload["ct"]),
                signature=_b64d(payload["sig"]),
                signer_public_key=_b64d(payload["signer_pk"]),
                context=_b64d(payload["context"]),
                version=version,
            )
        except PQCError:
            raise
        except Exception as exc:
            raise PQCError("invalid envelope") from exc


def generate_recipient_keypair() -> tuple[RecipientPrivateKey, RecipientPublicKey]:
    x_private = x25519.X25519PrivateKey.generate()
    mlkem_private = mlkem.MLKEM768PrivateKey.generate()
    public_key = RecipientPublicKey(
        x25519=x_private.public_key().public_bytes_raw(),
        mlkem=mlkem_private.public_key().public_bytes_raw(),
    )
    private_key = RecipientPrivateKey(
        x25519=x_private,
        mlkem=mlkem_private,
        public_key=public_key,
    )
    return private_key, public_key


def generate_signer_keypair() -> SignerKeypair:
    private_key = mldsa.MLDSA65PrivateKey.generate()
    return SignerKeypair(private_key=private_key, public_key=private_key.public_key())


def encrypt_message(
    plaintext: bytes,
    recipient_public: RecipientPublicKey,
    signer_private: mldsa.MLDSA65PrivateKey,
    context: bytes = b"",
) -> bytes:
    ephemeral_private = x25519.X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes_raw()

    recipient_x25519 = x25519.X25519PublicKey.from_public_bytes(recipient_public.x25519)
    x_shared = ephemeral_private.exchange(recipient_x25519)

    recipient_mlkem = mlkem.MLKEM768PublicKey.from_public_bytes(recipient_public.mlkem)
    mlkem_shared, mlkem_ciphertext = recipient_mlkem.encapsulate()

    transcript = _transcript(
        recipient_public=recipient_public,
        ephemeral_public=ephemeral_public,
        mlkem_ciphertext=mlkem_ciphertext,
        context=context,
    )
    key = _derive_key(x_shared, mlkem_shared, transcript, context)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, transcript)

    unsigned = Envelope(
        ephemeral_x25519_public=ephemeral_public,
        mlkem_ciphertext=mlkem_ciphertext,
        nonce=nonce,
        ciphertext=ciphertext,
        signature=b"",
        signer_public_key=signer_private.public_key().public_bytes_raw(),
        context=context,
    )
    signature = signer_private.sign(SIGN_PREFIX + unsigned.header_bytes())
    return replace(unsigned, signature=signature).to_bytes()


def decrypt_message(
    envelope_bytes: bytes,
    recipient_private: RecipientPrivateKey,
    expected_signer_public: bytes,
    context: bytes = b"",
) -> bytes:
    envelope = Envelope.from_bytes(envelope_bytes)

    if not hmac.compare_digest(envelope.signer_public_key, expected_signer_public):
        raise SignatureError("envelope was not signed by the expected key")

    try:
        signer_public = mldsa.MLDSA65PublicKey.from_public_bytes(
            envelope.signer_public_key
        )
        signer_public.verify(
            envelope.signature,
            SIGN_PREFIX + envelope.header_bytes(),
        )
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError("signature verification failed") from exc

    if envelope.context != context:
        raise DecryptionError("context does not match the signed envelope")

    transcript = _transcript(
        recipient_public=recipient_private.public_key,
        ephemeral_public=envelope.ephemeral_x25519_public,
        mlkem_ciphertext=envelope.mlkem_ciphertext,
        context=context,
    )

    try:
        ephemeral_public = x25519.X25519PublicKey.from_public_bytes(
            envelope.ephemeral_x25519_public
        )
        x_shared = recipient_private.x25519.exchange(ephemeral_public)
        mlkem_shared = recipient_private.mlkem.decapsulate(envelope.mlkem_ciphertext)
        key = _derive_key(x_shared, mlkem_shared, transcript, context)
        return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, transcript)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("decryption failed") from exc


def _transcript(
    recipient_public: RecipientPublicKey,
    ephemeral_public: bytes,
    mlkem_ciphertext: bytes,
    context: bytes,
) -> bytes:
    return hashlib.sha256(
        TRANSCRIPT_PREFIX
        + recipient_public.x25519
        + recipient_public.mlkem
        + ephemeral_public
        + mlkem_ciphertext
        + context
    ).digest()


def _derive_key(
    x_shared: bytes,
    mlkem_shared: bytes,
    transcript: bytes,
    context: bytes,
) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript,
        info=KDF_PREFIX + context,
    ).derive(x_shared + mlkem_shared)


def _canonical_json(payload: dict[str, str]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


__all__ = [
    "DecryptionError",
    "Envelope",
    "PQCError",
    "RecipientPrivateKey",
    "RecipientPublicKey",
    "SignatureError",
    "SignerKeypair",
    "decrypt_message",
    "encrypt_message",
    "generate_recipient_keypair",
    "generate_signer_keypair",
]
