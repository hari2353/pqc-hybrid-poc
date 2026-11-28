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

MAX_MESSAGE_BYTES = 1 << 20
MAX_ENVELOPE_BYTES = 2 << 20
MAX_CONTEXT_BYTES = 1024

X25519_PUBLIC_BYTES = 32
MLKEM768_PUBLIC_BYTES = 1184
MLKEM768_CIPHERTEXT_BYTES = 1088
MLDSA65_PUBLIC_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309
AESGCM_NONCE_BYTES = 12
AESGCM_TAG_BYTES = 16

ENVELOPE_FIELDS = frozenset(
    {"v", "context", "epk", "mlkem_ct", "nonce", "ct", "signer_pk", "sig"}
)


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
        self._validate()
        payload = self.header()
        payload["sig"] = _b64e(self.signature)
        return _canonical_json(payload)

    def _validate(self) -> None:
        if self.version != VERSION:
            raise PQCError(f"unsupported envelope version: {self.version!r}")
        if len(self.context) > MAX_CONTEXT_BYTES:
            raise PQCError("envelope context is too large")
        if len(self.ephemeral_x25519_public) != X25519_PUBLIC_BYTES:
            raise PQCError("invalid X25519 public key length")
        if len(self.mlkem_ciphertext) != MLKEM768_CIPHERTEXT_BYTES:
            raise PQCError("invalid ML-KEM ciphertext length")
        if len(self.nonce) != AESGCM_NONCE_BYTES:
            raise PQCError("invalid nonce length")
        if len(self.signature) != MLDSA65_SIGNATURE_BYTES:
            raise PQCError("invalid signature length")
        if len(self.signer_public_key) != MLDSA65_PUBLIC_BYTES:
            raise PQCError("invalid signer public key length")
        if len(self.ciphertext) < AESGCM_TAG_BYTES:
            raise PQCError("ciphertext is too short")
        if len(self.ciphertext) > MAX_MESSAGE_BYTES + AESGCM_TAG_BYTES:
            raise PQCError("ciphertext is too large")

    @classmethod
    def from_bytes(cls, data: bytes) -> "Envelope":
        if not isinstance(data, bytes):
            raise PQCError("envelope must be bytes")
        if len(data) > MAX_ENVELOPE_BYTES:
            raise PQCError("envelope is too large")

        try:
            payload = json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_no_duplicate_fields,
            )
            if not isinstance(payload, dict) or set(payload) != ENVELOPE_FIELDS:
                raise PQCError("envelope fields are invalid")

            envelope = cls(
                ephemeral_x25519_public=_b64d(payload["epk"]),
                mlkem_ciphertext=_b64d(payload["mlkem_ct"]),
                nonce=_b64d(payload["nonce"]),
                ciphertext=_b64d(payload["ct"]),
                signature=_b64d(payload["sig"]),
                signer_public_key=_b64d(payload["signer_pk"]),
                context=_b64d(payload["context"]),
                version=payload["v"],
            )
            envelope._validate()
            return envelope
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
    _validate_message(plaintext, context)
    _validate_recipient_public(recipient_public)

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
    if (
        not isinstance(expected_signer_public, bytes)
        or len(expected_signer_public) != MLDSA65_PUBLIC_BYTES
    ):
        raise SignatureError("expected signer public key has the wrong length")
    if not isinstance(context, bytes) or len(context) > MAX_CONTEXT_BYTES:
        raise DecryptionError("context is too large")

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


def _validate_message(plaintext: bytes, context: bytes) -> None:
    if not isinstance(plaintext, bytes):
        raise PQCError("plaintext must be bytes")
    if len(plaintext) > MAX_MESSAGE_BYTES:
        raise PQCError("plaintext is too large")
    if not isinstance(context, bytes):
        raise PQCError("context must be bytes")
    if len(context) > MAX_CONTEXT_BYTES:
        raise PQCError("context is too large")


def _validate_recipient_public(recipient_public: RecipientPublicKey) -> None:
    if len(recipient_public.x25519) != X25519_PUBLIC_BYTES:
        raise PQCError("invalid X25519 public key length")
    if len(recipient_public.mlkem) != MLKEM768_PUBLIC_BYTES:
        raise PQCError("invalid ML-KEM public key length")


def _no_duplicate_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    payload: dict[str, object] = {}
    for key, value in pairs:
        if key in payload:
            raise PQCError(f"duplicate envelope field: {key!r}")
        payload[key] = value
    return payload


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
    if not isinstance(text, str):
        raise PQCError("base64 field must be a string")
    data = base64.b64decode(text, validate=True)
    if base64.b64encode(data).decode("ascii") != text:
        raise PQCError("base64 field is not canonical")
    return data


__all__ = [
    "AESGCM_NONCE_BYTES",
    "AESGCM_TAG_BYTES",
    "DecryptionError",
    "Envelope",
    "MAX_CONTEXT_BYTES",
    "MAX_ENVELOPE_BYTES",
    "MAX_MESSAGE_BYTES",
    "MLDSA65_PUBLIC_BYTES",
    "MLDSA65_SIGNATURE_BYTES",
    "MLKEM768_CIPHERTEXT_BYTES",
    "MLKEM768_PUBLIC_BYTES",
    "PQCError",
    "RecipientPrivateKey",
    "RecipientPublicKey",
    "SignatureError",
    "SignerKeypair",
    "X25519_PUBLIC_BYTES",
    "decrypt_message",
    "encrypt_message",
    "generate_recipient_keypair",
    "generate_signer_keypair",
]
