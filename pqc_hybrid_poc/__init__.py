"""Hybrid post-quantum encryption POC.

Construction:
- HPKE (RFC 9180) with the X-Wing KEM (ML-KEM-768 + X25519),
  HKDF-SHA256, and AES-256-GCM.
- ML-DSA-65 signatures over the canonical envelope header.

This is a production-candidate reference implementation, not audited
cryptography. Do not use it to protect real data.
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519

VERSION = "pqc-hybrid-poc-v2"
SIGN_PREFIX = b"pqc-hybrid-poc:v2:sign:"
HPKE_INFO_PREFIX = b"pqc-hybrid-poc:v2:hpke:"

MAX_MESSAGE_BYTES = 1 << 20
MAX_ENVELOPE_BYTES = 2 << 20
MAX_CONTEXT_BYTES = 1024
MESSAGE_ID_BYTES = 16

BINARY_MAGIC = b"PQPB"
BINARY_VERSION = 1
BINARY_FIXED_BYTES = 4 + 1 + 2 + 4 + MESSAGE_ID_BYTES

X25519_PUBLIC_BYTES = 32
X25519_PRIVATE_BYTES = 32
MLKEM768_PUBLIC_BYTES = 1184
MLKEM768_PRIVATE_SEED_BYTES = 64
MLDSA65_PUBLIC_BYTES = 1952
MLDSA65_PRIVATE_SEED_BYTES = 32
MLDSA65_SIGNATURE_BYTES = 3309
AESGCM_TAG_BYTES = 16

HPKE_SUITE = hpke.Suite(
    hpke.KEM.MLKEM768_X25519,
    hpke.KDF.HKDF_SHA256,
    hpke.AEAD.AES_256_GCM,
)
HPKE_ENC_BYTES = hpke.KEM.enc_length(hpke.KEM.MLKEM768_X25519)

ENVELOPE_FIELDS = frozenset(
    {"v", "context", "hpke_ct", "msg_id", "signer_pk", "sig"}
)


class PQCError(Exception):
    """Base error for this POC."""


class DecryptionError(PQCError):
    """The envelope could not be decrypted."""


class SignatureError(PQCError):
    """The envelope signature is invalid."""


class ReplayError(PQCError):
    """The message ID was already seen."""


@dataclass(frozen=True)
class RecipientPublicKey:
    """X-Wing public key: ML-KEM-768 public key followed by X25519 public key."""

    mlkem: bytes
    x25519: bytes

    def to_bytes(self) -> bytes:
        return self.mlkem + self.x25519

    @classmethod
    def from_bytes(cls, data: bytes) -> RecipientPublicKey:
        if not isinstance(data, bytes) or len(data) != (
            MLKEM768_PUBLIC_BYTES + X25519_PUBLIC_BYTES
        ):
            raise PQCError("invalid recipient public key")
        return cls(
            mlkem=data[:MLKEM768_PUBLIC_BYTES],
            x25519=data[MLKEM768_PUBLIC_BYTES:],
        )

    def hpke_public_key(self) -> hpke.MLKEM768X25519PublicKey:
        return hpke.MLKEM768X25519PublicKey(
            mlkem.MLKEM768PublicKey.from_public_bytes(self.mlkem),
            x25519.X25519PublicKey.from_public_bytes(self.x25519),
        )


@dataclass(frozen=True)
class RecipientPrivateKey:
    """X-Wing private key with its derived public key."""

    mlkem: mlkem.MLKEM768PrivateKey
    x25519: x25519.X25519PrivateKey
    public_key: RecipientPublicKey

    def to_bytes(self) -> bytes:
        return self.mlkem.private_bytes_raw() + self.x25519.private_bytes_raw()

    @classmethod
    def from_bytes(cls, data: bytes) -> RecipientPrivateKey:
        if not isinstance(data, bytes) or len(data) != (
            MLKEM768_PRIVATE_SEED_BYTES + X25519_PRIVATE_BYTES
        ):
            raise PQCError("invalid recipient private key")
        mlkem_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(
            data[:MLKEM768_PRIVATE_SEED_BYTES]
        )
        x25519_key = x25519.X25519PrivateKey.from_private_bytes(
            data[MLKEM768_PRIVATE_SEED_BYTES:]
        )
        public_key = RecipientPublicKey(
            mlkem=mlkem_key.public_key().public_bytes_raw(),
            x25519=x25519_key.public_key().public_bytes_raw(),
        )
        return cls(mlkem=mlkem_key, x25519=x25519_key, public_key=public_key)

    def hpke_private_key(self) -> hpke.MLKEM768X25519PrivateKey:
        return hpke.MLKEM768X25519PrivateKey(self.mlkem, self.x25519)


@dataclass(frozen=True)
class SignerKeypair:
    private_key: mldsa.MLDSA65PrivateKey
    public_key: mldsa.MLDSA65PublicKey

    def to_bytes(self) -> bytes:
        return self.private_key.private_bytes_raw()

    @classmethod
    def from_bytes(cls, data: bytes) -> SignerKeypair:
        if not isinstance(data, bytes) or len(data) != MLDSA65_PRIVATE_SEED_BYTES:
            raise PQCError("invalid signer private key")
        private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(data)
        return cls(private_key=private_key, public_key=private_key.public_key())


@dataclass(frozen=True)
class Envelope:
    hpke_ciphertext: bytes
    signature: bytes
    signer_public_key: bytes
    context: bytes
    message_id: bytes
    version: str = VERSION

    def header(self) -> dict[str, str]:
        return {
            "v": self.version,
            "context": _b64e(self.context),
            "hpke_ct": _b64e(self.hpke_ciphertext),
            "msg_id": _b64e(self.message_id),
            "signer_pk": _b64e(self.signer_public_key),
        }

    def header_bytes(self) -> bytes:
        return _canonical_json(self.header())

    def to_bytes(self) -> bytes:
        self._validate()
        payload = self.header()
        payload["sig"] = _b64e(self.signature)
        return _canonical_json(payload)

    def to_binary(self) -> bytes:
        """Compact wire encoding. The signature still covers `header_bytes`."""
        self._validate()
        return b"".join(
            (
                BINARY_MAGIC,
                bytes((BINARY_VERSION,)),
                len(self.context).to_bytes(2, "big"),
                len(self.hpke_ciphertext).to_bytes(4, "big"),
                self.message_id,
                self.signer_public_key,
                self.signature,
                self.context,
                self.hpke_ciphertext,
            )
        )

    def _validate(self) -> None:
        if self.version != VERSION:
            raise PQCError(f"unsupported envelope version: {self.version!r}")
        if not isinstance(self.context, bytes):
            raise PQCError("envelope context must be bytes")
        if len(self.context) > MAX_CONTEXT_BYTES:
            raise PQCError("envelope context is too large")
        if not isinstance(self.message_id, bytes):
            raise PQCError("message ID must be bytes")
        if len(self.message_id) != MESSAGE_ID_BYTES:
            raise PQCError("invalid message ID length")
        if len(self.hpke_ciphertext) < HPKE_ENC_BYTES + AESGCM_TAG_BYTES:
            raise PQCError("HPKE ciphertext is too short")
        if len(self.hpke_ciphertext) > (
            HPKE_ENC_BYTES + MAX_MESSAGE_BYTES + AESGCM_TAG_BYTES
        ):
            raise PQCError("HPKE ciphertext is too large")
        if len(self.signature) != MLDSA65_SIGNATURE_BYTES:
            raise PQCError("invalid signature length")
        if len(self.signer_public_key) != MLDSA65_PUBLIC_BYTES:
            raise PQCError("invalid signer public key length")

    @classmethod
    def from_bytes(cls, data: bytes) -> Envelope:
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
                hpke_ciphertext=_b64d(payload["hpke_ct"]),
                signature=_b64d(payload["sig"]),
                signer_public_key=_b64d(payload["signer_pk"]),
                context=_b64d(payload["context"]),
                message_id=_b64d(payload["msg_id"]),
                version=payload["v"],
            )
            envelope._validate()
            return envelope
        except PQCError:
            raise
        except Exception as exc:
            raise PQCError("invalid envelope") from exc

    @classmethod
    def from_binary(cls, data: bytes) -> Envelope:
        if not isinstance(data, bytes):
            raise PQCError("envelope must be bytes")
        if len(data) > MAX_ENVELOPE_BYTES:
            raise PQCError("envelope is too large")
        fixed = (
            BINARY_FIXED_BYTES
            + MLDSA65_PUBLIC_BYTES
            + MLDSA65_SIGNATURE_BYTES
        )
        if len(data) < fixed or data[:4] != BINARY_MAGIC:
            raise PQCError("invalid binary envelope")
        if data[4] != BINARY_VERSION:
            raise PQCError("unsupported binary envelope version")
        context_len = int.from_bytes(data[5:7], "big")
        ciphertext_len = int.from_bytes(data[7:11], "big")
        offset = 11
        message_id = data[offset : offset + MESSAGE_ID_BYTES]
        offset += MESSAGE_ID_BYTES
        signer_public_key = data[offset : offset + MLDSA65_PUBLIC_BYTES]
        offset += MLDSA65_PUBLIC_BYTES
        signature = data[offset : offset + MLDSA65_SIGNATURE_BYTES]
        offset += MLDSA65_SIGNATURE_BYTES
        if len(data) != offset + context_len + ciphertext_len:
            raise PQCError("binary envelope length mismatch")
        context = data[offset : offset + context_len]
        offset += context_len
        envelope = cls(
            hpke_ciphertext=data[offset:],
            signature=signature,
            signer_public_key=signer_public_key,
            context=context,
            message_id=message_id,
        )
        envelope._validate()
        return envelope


class ReplayCache:
    """In-memory, per-process replay cache.

    Production deployments need a shared, durable store with the same
    semantics; this class is a reference implementation.
    """

    def __init__(
        self, max_entries: int = 100_000, ttl_seconds: float = 300.0
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._entries: OrderedDict[bytes, float] = OrderedDict()
        self._lock = threading.Lock()

    def check_and_store(self, message_id: bytes) -> None:
        if not isinstance(message_id, bytes) or len(message_id) != MESSAGE_ID_BYTES:
            raise PQCError("invalid message ID")
        now = time.monotonic()
        with self._lock:
            self._evict(now)
            if message_id in self._entries:
                raise ReplayError("message replay detected")
            if len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
            self._entries[message_id] = now

    def _evict(self, now: float) -> None:
        cutoff = now - self._ttl_seconds
        while self._entries:
            _, first_seen = next(iter(self._entries.items()))
            if first_seen >= cutoff:
                break
            self._entries.popitem(last=False)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


def generate_recipient_keypair() -> tuple[RecipientPrivateKey, RecipientPublicKey]:
    mlkem_key = mlkem.MLKEM768PrivateKey.generate()
    x25519_key = x25519.X25519PrivateKey.generate()
    public_key = RecipientPublicKey(
        mlkem=mlkem_key.public_key().public_bytes_raw(),
        x25519=x25519_key.public_key().public_bytes_raw(),
    )
    private_key = RecipientPrivateKey(
        mlkem=mlkem_key,
        x25519=x25519_key,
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
    message_id: bytes | None = None,
    binary: bool = False,
) -> bytes:
    _validate_message(plaintext, context)
    _validate_recipient_public(recipient_public)
    if message_id is None:
        message_id = os.urandom(MESSAGE_ID_BYTES)
    elif not isinstance(message_id, bytes) or len(message_id) != MESSAGE_ID_BYTES:
        raise PQCError("message ID must be 16 bytes")

    info = _hpke_info(context, recipient_public, message_id)
    hpke_ciphertext = HPKE_SUITE.encrypt(
        plaintext,
        recipient_public.hpke_public_key(),
        info,
    )

    unsigned = Envelope(
        hpke_ciphertext=hpke_ciphertext,
        signature=b"",
        signer_public_key=signer_private.public_key().public_bytes_raw(),
        context=context,
        message_id=message_id,
    )
    signature = signer_private.sign(SIGN_PREFIX + unsigned.header_bytes())
    envelope = replace(unsigned, signature=signature)
    return envelope.to_binary() if binary else envelope.to_bytes()


def decrypt_message(
    envelope_bytes: bytes,
    recipient_private: RecipientPrivateKey,
    expected_signer_public: bytes,
    context: bytes = b"",
    replay_cache: ReplayCache | None = None,
) -> bytes:
    if not isinstance(expected_signer_public, bytes) or len(
        expected_signer_public
    ) != MLDSA65_PUBLIC_BYTES:
        raise SignatureError("expected signer public key has the wrong length")
    if not isinstance(context, bytes) or len(context) > MAX_CONTEXT_BYTES:
        raise DecryptionError("context is invalid")
    if not isinstance(envelope_bytes, bytes):
        raise PQCError("envelope must be bytes")

    envelope = (
        Envelope.from_binary(envelope_bytes)
        if envelope_bytes[:4] == BINARY_MAGIC
        else Envelope.from_bytes(envelope_bytes)
    )
    if not hmac.compare_digest(envelope.context, context):
        raise DecryptionError("context mismatch")
    if not hmac.compare_digest(envelope.signer_public_key, expected_signer_public):
        raise SignatureError("unexpected signer public key")

    try:
        signer = mldsa.MLDSA65PublicKey.from_public_bytes(expected_signer_public)
        signer.verify(
            envelope.signature,
            SIGN_PREFIX + envelope.header_bytes(),
        )
    except InvalidSignature as exc:
        raise SignatureError("invalid envelope signature") from exc
    except ValueError as exc:
        raise SignatureError("invalid signer public key") from exc

    if replay_cache is not None:
        replay_cache.check_and_store(envelope.message_id)

    info = _hpke_info(
        envelope.context,
        recipient_private.public_key,
        envelope.message_id,
    )
    try:
        return HPKE_SUITE.decrypt(
            envelope.hpke_ciphertext,
            recipient_private.hpke_private_key(),
            info,
        )
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("HPKE decryption failed") from exc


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


def _hpke_info(
    context: bytes,
    recipient_public: RecipientPublicKey,
    message_id: bytes,
) -> bytes:
    return HPKE_INFO_PREFIX + _canonical_json(
        {
            "context": _b64e(context),
            "recipient": _b64e(recipient_public.to_bytes()),
            "msg_id": _b64e(message_id),
        }
    )


def _canonical_json(payload: dict[str, str]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise PQCError("base64 field must be a string")
    data = base64.b64decode(text, validate=True)
    if base64.b64encode(data).decode("ascii") != text:
        raise PQCError("base64 field is not canonical")
    return data


def _no_duplicate_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    payload: dict[str, object] = {}
    for key, value in pairs:
        if key in payload:
            raise PQCError(f"duplicate envelope field: {key!r}")
        payload[key] = value
    return payload


__all__ = [
    "AESGCM_TAG_BYTES",
    "BINARY_FIXED_BYTES",
    "BINARY_MAGIC",
    "BINARY_VERSION",
    "DecryptionError",
    "Envelope",
    "HPKE_ENC_BYTES",
    "MAX_CONTEXT_BYTES",
    "MAX_ENVELOPE_BYTES",
    "MAX_MESSAGE_BYTES",
    "MESSAGE_ID_BYTES",
    "MLDSA65_PUBLIC_BYTES",
    "MLDSA65_SIGNATURE_BYTES",
    "MLKEM768_PUBLIC_BYTES",
    "PQCError",
    "RecipientPrivateKey",
    "RecipientPublicKey",
    "ReplayCache",
    "ReplayError",
    "SignatureError",
    "SignerKeypair",
    "VERSION",
    "decrypt_message",
    "encrypt_message",
    "generate_recipient_keypair",
    "generate_signer_keypair",
]
