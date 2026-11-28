import base64
import json
import unittest
from dataclasses import replace

from pqc_hybrid_poc import (
    MAX_CONTEXT_BYTES,
    MAX_ENVELOPE_BYTES,
    MAX_MESSAGE_BYTES,
    DecryptionError,
    Envelope,
    PQCError,
    SignatureError,
    decrypt_message,
    encrypt_message,
    generate_recipient_keypair,
    generate_signer_keypair,
)

CONTEXT = b"demo: alice -> bob"


class HybridPQCTest(unittest.TestCase):
    def setUp(self):
        self.bob_private, self.bob_public = generate_recipient_keypair()
        self.alice_signer = generate_signer_keypair()
        self.alice_public = self.alice_signer.public_key.public_bytes_raw()
        self.message = b"hello from alice"
        self.envelope_bytes = encrypt_message(
            self.message,
            self.bob_public,
            self.alice_signer.private_key,
            CONTEXT,
        )

    def test_round_trip_returns_original_plaintext(self):
        self.assertEqual(
            decrypt_message(
                self.envelope_bytes, self.bob_private, self.alice_public, CONTEXT
            ),
            self.message,
        )

    def test_wrong_recipient_key_is_rejected(self):
        charlie_private, _ = generate_recipient_keypair()

        with self.assertRaises(DecryptionError):
            decrypt_message(
                self.envelope_bytes, charlie_private, self.alice_public, CONTEXT
            )

    def test_tampered_ciphertext_is_rejected(self):
        envelope = Envelope.from_bytes(self.envelope_bytes)
        tampered = replace(
            envelope,
            ciphertext=bytes([envelope.ciphertext[0] ^ 1]) + envelope.ciphertext[1:],
        )

        with self.assertRaises(SignatureError):
            decrypt_message(
                tampered.to_bytes(), self.bob_private, self.alice_public, CONTEXT
            )

    def test_tampered_signature_is_rejected(self):
        envelope = Envelope.from_bytes(self.envelope_bytes)
        tampered_signature = bytearray(envelope.signature)
        tampered_signature[0] ^= 1
        tampered = replace(envelope, signature=bytes(tampered_signature))

        with self.assertRaises(SignatureError):
            decrypt_message(
                tampered.to_bytes(), self.bob_private, self.alice_public, CONTEXT
            )

    def test_wrong_context_is_rejected(self):
        with self.assertRaises(DecryptionError):
            decrypt_message(
                self.envelope_bytes, self.bob_private, self.alice_public, b"wrong context"
            )

    def test_unexpected_signer_key_is_rejected(self):
        mallory = generate_signer_keypair()
        forged = encrypt_message(
            b"forged message",
            self.bob_public,
            mallory.private_key,
            CONTEXT,
        )

        with self.assertRaises(SignatureError):
            decrypt_message(forged, self.bob_private, self.alice_public, CONTEXT)

    def test_envelope_serialization_round_trip(self):
        envelope = Envelope.from_bytes(self.envelope_bytes)

        self.assertEqual(envelope.to_bytes(), self.envelope_bytes)
        self.assertEqual(
            decrypt_message(
                envelope.to_bytes(), self.bob_private, self.alice_public, CONTEXT
            ),
            self.message,
        )

    def test_invalid_envelope_cannot_be_serialized(self):
        envelope = Envelope.from_bytes(self.envelope_bytes)
        bad = replace(envelope, nonce=b"short")

        with self.assertRaises(PQCError):
            bad.to_bytes()

    def test_oversized_message_is_rejected(self):
        with self.assertRaises(PQCError):
            encrypt_message(
                b"x" * (MAX_MESSAGE_BYTES + 1),
                self.bob_public,
                self.alice_signer.private_key,
                CONTEXT,
            )

    def test_oversized_context_is_rejected(self):
        with self.assertRaises(PQCError):
            encrypt_message(
                self.message,
                self.bob_public,
                self.alice_signer.private_key,
                b"c" * (MAX_CONTEXT_BYTES + 1),
            )

    def test_oversized_envelope_is_rejected(self):
        with self.assertRaises(PQCError):
            Envelope.from_bytes(b"{" + b" " * MAX_ENVELOPE_BYTES)

    def test_unknown_envelope_field_is_rejected(self):
        payload = json.loads(self.envelope_bytes)
        payload["extra"] = "x"

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_duplicate_envelope_field_is_rejected(self):
        raw = self.envelope_bytes.decode("utf-8")
        raw = raw[:-1] + ',"v":"duplicate"}'

        with self.assertRaises(PQCError):
            Envelope.from_bytes(raw.encode("utf-8"))

    def test_invalid_base64_is_rejected(self):
        payload = json.loads(self.envelope_bytes)
        payload["epk"] = "not-base64!"

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_wrong_length_nonce_is_rejected(self):
        payload = json.loads(self.envelope_bytes)
        payload["nonce"] = base64.b64encode(b"short").decode("ascii")

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_short_ciphertext_is_rejected(self):
        payload = json.loads(self.envelope_bytes)
        payload["ct"] = base64.b64encode(b"x" * 15).decode("ascii")

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
