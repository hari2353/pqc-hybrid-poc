import base64
import json
import random
import unittest
from dataclasses import replace

from pqc_hybrid_poc import (
    BINARY_FIXED_BYTES,
    BINARY_MAGIC,
    BINARY_VERSION,
    HPKE_ENC_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_ENVELOPE_BYTES,
    MAX_MESSAGE_BYTES,
    MESSAGE_ID_BYTES,
    MLDSA65_PUBLIC_BYTES,
    MLDSA65_SIGNATURE_BYTES,
    DecryptionError,
    Envelope,
    PQCError,
    RecipientPrivateKey,
    RecipientPublicKey,
    ReplayCache,
    ReplayError,
    SignatureError,
    SignerKeypair,
    decrypt_message,
    encrypt_message,
    generate_recipient_keypair,
    generate_signer_keypair,
)

CONTEXT = b"demo: alice -> bob"


class HybridPQCTest(unittest.TestCase):
    def setUp(self) -> None:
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

    def test_round_trip_returns_original_plaintext(self) -> None:
        self.assertEqual(
            decrypt_message(
                self.envelope_bytes, self.bob_private, self.alice_public, CONTEXT
            ),
            self.message,
        )

    def test_wrong_recipient_key_is_rejected(self) -> None:
        charlie_private, _ = generate_recipient_keypair()

        with self.assertRaises(DecryptionError):
            decrypt_message(
                self.envelope_bytes, charlie_private, self.alice_public, CONTEXT
            )

    def test_tampered_ciphertext_is_rejected(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)
        tampered = replace(
            envelope,
            hpke_ciphertext=bytes([envelope.hpke_ciphertext[0] ^ 1])
            + envelope.hpke_ciphertext[1:],
        )

        with self.assertRaises(SignatureError):
            decrypt_message(
                tampered.to_bytes(), self.bob_private, self.alice_public, CONTEXT
            )

    def test_tampered_signature_is_rejected(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)
        tampered_signature = bytearray(envelope.signature)
        tampered_signature[0] ^= 1
        tampered = replace(envelope, signature=bytes(tampered_signature))

        with self.assertRaises(SignatureError):
            decrypt_message(
                tampered.to_bytes(), self.bob_private, self.alice_public, CONTEXT
            )

    def test_wrong_context_is_rejected(self) -> None:
        with self.assertRaises(DecryptionError):
            decrypt_message(
                self.envelope_bytes,
                self.bob_private,
                self.alice_public,
                b"wrong context",
            )

    def test_unexpected_signer_key_is_rejected(self) -> None:
        mallory = generate_signer_keypair()
        forged = encrypt_message(
            b"forged message",
            self.bob_public,
            mallory.private_key,
            CONTEXT,
        )

        with self.assertRaises(SignatureError):
            decrypt_message(forged, self.bob_private, self.alice_public, CONTEXT)

    def test_envelope_serialization_round_trip(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)

        self.assertEqual(envelope.to_bytes(), self.envelope_bytes)
        self.assertEqual(
            decrypt_message(
                envelope.to_bytes(), self.bob_private, self.alice_public, CONTEXT
            ),
            self.message,
        )

    def test_invalid_envelope_cannot_be_serialized(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)
        bad = replace(envelope, hpke_ciphertext=b"short")

        with self.assertRaises(PQCError):
            bad.to_bytes()

    def test_explicit_message_id_round_trip(self) -> None:
        message_id = b"0123456789abcdef"
        envelope_bytes = encrypt_message(
            self.message,
            self.bob_public,
            self.alice_signer.private_key,
            CONTEXT,
            message_id,
        )
        envelope = Envelope.from_bytes(envelope_bytes)

        self.assertEqual(envelope.message_id, message_id)
        self.assertEqual(
            decrypt_message(
                envelope_bytes, self.bob_private, self.alice_public, CONTEXT
            ),
            self.message,
        )

    def test_invalid_message_id_is_rejected(self) -> None:
        with self.assertRaises(PQCError):
            encrypt_message(
                self.message,
                self.bob_public,
                self.alice_signer.private_key,
                CONTEXT,
                b"short",
            )

    def test_oversized_message_is_rejected(self) -> None:
        with self.assertRaises(PQCError):
            encrypt_message(
                b"x" * (MAX_MESSAGE_BYTES + 1),
                self.bob_public,
                self.alice_signer.private_key,
                CONTEXT,
            )

    def test_oversized_context_is_rejected(self) -> None:
        with self.assertRaises(PQCError):
            encrypt_message(
                self.message,
                self.bob_public,
                self.alice_signer.private_key,
                b"c" * (MAX_CONTEXT_BYTES + 1),
            )

    def test_oversized_envelope_is_rejected(self) -> None:
        with self.assertRaises(PQCError):
            Envelope.from_bytes(b"{" + b" " * MAX_ENVELOPE_BYTES)

    def test_unknown_envelope_field_is_rejected(self) -> None:
        payload = json.loads(self.envelope_bytes)
        payload["extra"] = "x"

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_duplicate_envelope_field_is_rejected(self) -> None:
        raw = self.envelope_bytes.decode("utf-8")
        raw = raw[:-1] + ',"v":"duplicate"}'

        with self.assertRaises(PQCError):
            Envelope.from_bytes(raw.encode("utf-8"))

    def test_invalid_base64_is_rejected(self) -> None:
        payload = json.loads(self.envelope_bytes)
        payload["hpke_ct"] = "not-base64!"

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_short_ciphertext_is_rejected(self) -> None:
        payload = json.loads(self.envelope_bytes)
        payload["hpke_ct"] = base64.b64encode(b"x" * 15).decode("ascii")

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_wrong_length_message_id_is_rejected(self) -> None:
        payload = json.loads(self.envelope_bytes)
        payload["msg_id"] = base64.b64encode(b"short").decode("ascii")

        with self.assertRaises(PQCError):
            Envelope.from_bytes(json.dumps(payload).encode("utf-8"))

    def test_replay_cache_rejects_second_decryption(self) -> None:
        cache = ReplayCache()

        decrypt_message(
            self.envelope_bytes,
            self.bob_private,
            self.alice_public,
            CONTEXT,
            cache,
        )
        with self.assertRaises(ReplayError):
            decrypt_message(
                self.envelope_bytes,
                self.bob_private,
                self.alice_public,
                CONTEXT,
                cache,
            )

    def test_replay_cache_allows_distinct_messages(self) -> None:
        cache = ReplayCache()
        second = encrypt_message(
            b"second message",
            self.bob_public,
            self.alice_signer.private_key,
            CONTEXT,
        )

        decrypt_message(
            self.envelope_bytes,
            self.bob_private,
            self.alice_public,
            CONTEXT,
            cache,
        )
        self.assertEqual(
            decrypt_message(
                second, self.bob_private, self.alice_public, CONTEXT, cache
            ),
            b"second message",
        )

    def test_replay_cache_evicts_oldest_entry(self) -> None:
        cache = ReplayCache(max_entries=2)
        ids = [bytes([i]) * MESSAGE_ID_BYTES for i in range(3)]

        for message_id in ids:
            cache.check_and_store(message_id)

        cache.check_and_store(ids[0])

    def test_replay_cache_rejects_invalid_message_id(self) -> None:
        cache = ReplayCache()

        with self.assertRaises(PQCError):
            cache.check_and_store(b"short")

    def test_recipient_key_serialization_round_trip(self) -> None:
        restored_private = RecipientPrivateKey.from_bytes(self.bob_private.to_bytes())
        restored_public = RecipientPublicKey.from_bytes(self.bob_public.to_bytes())

        self.assertEqual(restored_private.public_key, self.bob_public)
        self.assertEqual(restored_public, self.bob_public)
        self.assertEqual(
            decrypt_message(
                self.envelope_bytes,
                restored_private,
                self.alice_public,
                CONTEXT,
            ),
            self.message,
        )

    def test_signer_key_serialization_round_trip(self) -> None:
        restored = SignerKeypair.from_bytes(self.alice_signer.to_bytes())

        self.assertEqual(
            restored.public_key.public_bytes_raw(),
            self.alice_public,
        )
        self.assertEqual(
            decrypt_message(
                self.envelope_bytes,
                self.bob_private,
                restored.public_key.public_bytes_raw(),
                CONTEXT,
            ),
            self.message,
        )

    def test_invalid_key_lengths_are_rejected(self) -> None:
        with self.assertRaises(PQCError):
            RecipientPrivateKey.from_bytes(b"short")
        with self.assertRaises(PQCError):
            RecipientPublicKey.from_bytes(b"short")
        with self.assertRaises(PQCError):
            SignerKeypair.from_bytes(b"short")

    def test_envelope_carries_expected_hpke_overhead(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)

        self.assertEqual(
            len(envelope.hpke_ciphertext),
            HPKE_ENC_BYTES + len(self.message) + 16,
        )

    def test_random_mutations_do_not_crash(self) -> None:
        rng = random.Random(1234)
        for _ in range(200):
            mutated = bytearray(self.envelope_bytes)
            position = rng.randrange(len(mutated))
            mutated[position] ^= 1 << rng.randrange(8)
            try:
                plaintext = decrypt_message(
                    bytes(mutated),
                    self.bob_private,
                    self.alice_public,
                    CONTEXT,
                )
            except PQCError:
                continue
            self.assertEqual(plaintext, self.message)

    def test_binary_round_trip(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)
        binary = envelope.to_binary()

        self.assertEqual(binary[:4], BINARY_MAGIC)
        self.assertEqual(binary[4], BINARY_VERSION)
        self.assertEqual(Envelope.from_binary(binary), envelope)
        self.assertEqual(
            decrypt_message(binary, self.bob_private, self.alice_public, CONTEXT),
            self.message,
        )

    def test_binary_is_smaller_than_json(self) -> None:
        envelope = Envelope.from_bytes(self.envelope_bytes)
        expected = (
            BINARY_FIXED_BYTES
            + MLDSA65_PUBLIC_BYTES
            + MLDSA65_SIGNATURE_BYTES
            + len(CONTEXT)
            + len(envelope.hpke_ciphertext)
        )

        self.assertEqual(len(envelope.to_binary()), expected)
        self.assertLess(len(envelope.to_binary()), len(self.envelope_bytes))

    def test_encrypt_binary_round_trip(self) -> None:
        binary = encrypt_message(
            self.message,
            self.bob_public,
            self.alice_signer.private_key,
            CONTEXT,
            binary=True,
        )

        self.assertEqual(binary[:4], BINARY_MAGIC)
        self.assertEqual(
            decrypt_message(binary, self.bob_private, self.alice_public, CONTEXT),
            self.message,
        )

    def test_binary_trailing_bytes_are_rejected(self) -> None:
        binary = Envelope.from_bytes(self.envelope_bytes).to_binary()

        with self.assertRaises(PQCError):
            Envelope.from_binary(binary + b"\x00")

    def test_binary_truncation_is_rejected(self) -> None:
        binary = Envelope.from_bytes(self.envelope_bytes).to_binary()

        with self.assertRaises(PQCError):
            Envelope.from_binary(binary[:-1])

    def test_binary_wrong_magic_is_rejected(self) -> None:
        binary = Envelope.from_bytes(self.envelope_bytes).to_binary()

        with self.assertRaises(PQCError):
            Envelope.from_binary(b"XXXX" + binary[4:])

    def test_binary_wrong_version_is_rejected(self) -> None:
        binary = Envelope.from_bytes(self.envelope_bytes).to_binary()
        tampered = binary[:4] + bytes((BINARY_VERSION + 1,)) + binary[5:]

        with self.assertRaises(PQCError):
            Envelope.from_binary(tampered)

    def test_binary_tampered_ciphertext_is_rejected(self) -> None:
        binary = bytearray(Envelope.from_bytes(self.envelope_bytes).to_binary())
        binary[-1] ^= 1

        with self.assertRaises(SignatureError):
            decrypt_message(bytes(binary), self.bob_private, self.alice_public, CONTEXT)

    def test_binary_random_mutations_do_not_crash(self) -> None:
        binary = Envelope.from_bytes(self.envelope_bytes).to_binary()
        rng = random.Random(5678)
        for _ in range(200):
            mutated = bytearray(binary)
            position = rng.randrange(len(mutated))
            mutated[position] ^= 1 << rng.randrange(8)
            try:
                plaintext = decrypt_message(
                    bytes(mutated),
                    self.bob_private,
                    self.alice_public,
                    CONTEXT,
                )
            except PQCError:
                continue
            self.assertEqual(plaintext, self.message)


if __name__ == "__main__":
    unittest.main()
