import unittest
from dataclasses import replace

from pqc_hybrid_poc import (
    DecryptionError,
    Envelope,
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


if __name__ == "__main__":
    unittest.main()
