#!/usr/bin/env python3
"""Unit tests for verify-intent parsing, hashing, decoding, and verdicts."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import verify_intent as subject  # noqa: E402


FIXTURES = ROOT / "tests" / "fixtures"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class NormalizationTests(unittest.TestCase):
    def test_normalize_uint_accepts_equivalent_formats(self):
        self.assertEqual(subject.normalize_uint(42, "value"), 42)
        self.assertEqual(subject.normalize_uint("42", "value"), 42)
        self.assertEqual(subject.normalize_uint("0x2a", "value"), 42)

    def test_normalize_uint_rejects_bool_negative_and_leading_zero(self):
        for value in (True, -1, "-1", "01"):
            with self.subTest(value=value):
                with self.assertRaises(subject.VerificationInputError):
                    subject.normalize_uint(value, "value")

    def test_normalize_uint_rejects_overlong_decimal_string(self):
        with self.assertRaisesRegex(
            subject.VerificationInputError, "outside uint256 range"
        ):
            subject.normalize_uint("9" * 5000, "value")

    def test_json_rejects_duplicate_keys(self):
        with self.assertRaises(subject.DuplicateKeyError):
            subject.strict_json_loads('{"chainId":1,"chainId":2}', "test")

    def test_json_rejects_overlong_bare_integer(self):
        with self.assertRaisesRegex(subject.VerificationInputError, "not valid JSON"):
            subject.strict_json_loads('{"value":' + ("9" * 5000) + "}", "test")

    def test_file_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            oversized = Path(directory) / "oversized.json"
            oversized.write_bytes(b" " * (subject.MAX_JSON_BYTES + 1))
            with self.assertRaisesRegex(
                subject.VerificationInputError, "exceeds .*byte limit"
            ):
                subject.load_json_file(oversized, "test")

    def test_address_and_bytes_are_normalized(self):
        self.assertEqual(
            subject.normalize_address(
                "0x1234567890ABCDEF1234567890ABCDEF12345678", "address"
            ),
            "0x1234567890abcdef1234567890abcdef12345678",
        )
        self.assertEqual(subject.normalize_bytes("0xAABB", "data"), "0xaabb")


class HashingTests(unittest.TestCase):
    def test_keccak_empty_vector(self):
        self.assertEqual(
            subject.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_safe_hash_known_vector(self):
        expected = subject.parse_expected(fixture("expected-intent.json"))
        self.assertEqual(
            subject.safe_transaction_hash(expected),
            "0x73b626db110dfbd13a337b1e7dd0781e731460416c052e3c9156c6b0da503659",
        )


class VerificationTests(unittest.TestCase):
    def test_match_decodes_erc20_transfer(self):
        result = subject.verify(
            fixture("expected-intent.json"), fixture("actual-typed-data.json")
        )
        self.assertEqual(result["verdict"], "MATCH")
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["signing_authorized"])
        self.assertEqual(result["decoded"]["kind"], "erc20-transfer")
        self.assertEqual(result["decoded"]["amount"], "1000000")

    def test_mismatch_reports_exact_field(self):
        result = subject.verify(
            fixture("expected-intent.json"), fixture("actual-mismatch.json")
        )
        self.assertEqual(result["verdict"], "MISMATCH")
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["differences"][0]["field"], "transaction.to")
        self.assertFalse(result["hashes"]["match"])

    def test_unknown_selector_fails_closed(self):
        expected = fixture("expected-intent.json")
        actual = fixture("actual-typed-data.json")
        expected["transaction"]["data"] = "0xdeadbeef"
        actual["message"]["data"] = "0xdeadbeef"
        result = subject.verify(expected, actual)
        self.assertEqual(result["verdict"], "UNVERIFIABLE")
        self.assertIn("UNKNOWN_CALL", [risk["code"] for risk in result["risks"]])

    def test_custom_refund_fields_fail_closed(self):
        expected = fixture("expected-intent.json")
        actual = fixture("actual-typed-data.json")
        expected["transaction"]["gasPrice"] = "1"
        actual["message"]["gasPrice"] = "1"
        result = subject.verify(expected, actual)
        self.assertEqual(result["verdict"], "UNVERIFIABLE")
        self.assertIn("CUSTOM_GAS_PRICE", [risk["code"] for risk in result["risks"]])

    def test_multisend_is_decoded_but_not_approved(self):
        expected = fixture("expected-intent.json")
        actual = fixture("actual-typed-data.json")
        packed = (
            b"\x00"
            + bytes.fromhex("44" * 20)
            + (1).to_bytes(32, "big")
            + (0).to_bytes(32, "big")
        )
        body = (
            (32).to_bytes(32, "big")
            + len(packed).to_bytes(32, "big")
            + packed
            + (b"\x00" * ((32 - len(packed) % 32) % 32))
        )
        calldata = subject.SELECTOR_MULTISEND + body.hex()
        expected["transaction"]["data"] = calldata
        expected["transaction"]["operation"] = 1
        actual["message"]["data"] = calldata
        actual["message"]["operation"] = 1
        result = subject.verify(expected, actual)
        self.assertEqual(result["verdict"], "UNVERIFIABLE")
        self.assertEqual(result["decoded"]["kind"], "multisend")
        self.assertEqual(result["decoded"]["calls"][0]["to"], "0x" + ("44" * 20))
        codes = [risk["code"] for risk in result["risks"]]
        self.assertIn("OUTER_DELEGATECALL", codes)
        self.assertIn("UNVERIFIED_MULTISEND_TARGET", codes)

    def test_rejects_modified_eip712_type(self):
        actual = fixture("actual-typed-data.json")
        actual["types"]["SafeTx"] = copy.deepcopy(actual["types"]["SafeTx"])
        actual["types"]["SafeTx"][0]["type"] = "bytes32"
        with self.assertRaises(subject.VerificationInputError):
            subject.verify(fixture("expected-intent.json"), actual)

    def test_rpc_request_extracts_signer(self):
        result = subject.verify(
            fixture("expected-intent.json"), fixture("actual-rpc-request.json")
        )
        self.assertEqual(result["verdict"], "MATCH")
        self.assertEqual(result["actual_kind"], "eth_signTypedData_v4")
        self.assertEqual(result["signer"], "0x" + ("99" * 20))

    def test_rpc_request_accepts_string_encoded_typed_data(self):
        request = fixture("actual-rpc-request.json")
        request["params"][1] = json.dumps(request["params"][1])
        result = subject.verify(fixture("expected-intent.json"), request)
        self.assertEqual(result["verdict"], "MATCH")


if __name__ == "__main__":
    unittest.main()
