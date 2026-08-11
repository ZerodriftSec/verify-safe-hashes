#!/usr/bin/env python3
"""End-to-end tests for the verify-intent executable interface."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "verify_intent.py"
FIXTURES = ROOT / "tests" / "fixtures"


class VerifyIntentIntegrationTests(unittest.TestCase):
    def run_cli(self, actual_name):
        return subprocess.run(
            [
                sys.executable,
                str(CLI),
                "--expected",
                str(FIXTURES / "expected-intent.json"),
                "--actual",
                str(FIXTURES / actual_name),
            ],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )

    def run_actual_text(self, actual_text):
        with tempfile.TemporaryDirectory() as directory:
            actual_file = Path(directory) / "actual.json"
            actual_file.write_text(actual_text, encoding="utf-8")
            return subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--expected",
                    str(FIXTURES / "expected-intent.json"),
                    "--actual",
                    str(actual_file),
                ],
                check=False,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )

    def assert_structured_input_error(self, result):
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(payload["verdict"], "ERROR")
        self.assertEqual(payload["exit_code"], 2)
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["verified"])
        self.assertFalse(payload["signing_authorized"])
        self.assertNotIn("Traceback", result.stderr)

    def test_direct_typed_data_match_exit_zero(self):
        result = self.run_cli("actual-typed-data.json")
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(payload["verdict"], "MATCH")
        self.assertFalse(payload["signing_authorized"])

    def test_json_rpc_request_match_exit_zero(self):
        result = self.run_cli("actual-rpc-request.json")
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(payload["actual_kind"], "eth_signTypedData_v4")
        self.assertEqual(payload["signer"], "0x" + ("99" * 20))

    def test_mismatch_exit_one_and_identifies_field(self):
        result = self.run_cli("actual-mismatch.json")
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(payload["verdict"], "MISMATCH")
        self.assertEqual(payload["differences"][0]["field"], "transaction.to")

    def test_unknown_selector_exit_three(self):
        expected = json.loads(
            (FIXTURES / "expected-intent.json").read_text(encoding="utf-8")
        )
        actual = json.loads(
            (FIXTURES / "actual-typed-data.json").read_text(encoding="utf-8")
        )
        expected["transaction"]["data"] = "0xdeadbeef"
        actual["message"]["data"] = "0xdeadbeef"
        with tempfile.TemporaryDirectory() as directory:
            expected_file = Path(directory) / "expected.json"
            actual_file = Path(directory) / "actual.json"
            expected_file.write_text(json.dumps(expected), encoding="utf-8")
            actual_file.write_text(json.dumps(actual), encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--expected",
                    str(expected_file),
                    "--actual",
                    str(actual_file),
                ],
                check=False,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(payload["verdict"], "UNVERIFIABLE")
        self.assertIn("UNKNOWN_CALL", [risk["code"] for risk in payload["risks"]])

    def test_invalid_json_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.json"
            bad.write_text('{"types":', encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--expected",
                    str(FIXTURES / "expected-intent.json"),
                    "--actual",
                    str(bad),
                ],
                check=False,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(payload["verdict"], "ERROR")
        self.assertFalse(payload["signing_authorized"])

    def test_overlong_bare_decimal_returns_structured_error(self):
        actual = (FIXTURES / "actual-typed-data.json").read_text(encoding="utf-8")
        actual = actual.replace('"nonce": "7"', '"nonce": ' + ("9" * 5000), 1)
        self.assert_structured_input_error(self.run_actual_text(actual))

    def test_overlong_quoted_decimal_returns_structured_error(self):
        actual = (FIXTURES / "actual-typed-data.json").read_text(encoding="utf-8")
        actual = actual.replace('"nonce": "7"', '"nonce": "' + ("9" * 5000) + '"', 1)
        self.assert_structured_input_error(self.run_actual_text(actual))


if __name__ == "__main__":
    unittest.main()
