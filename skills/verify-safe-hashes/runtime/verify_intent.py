#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independently compare an approved Safe intent with wallet EIP-712 data."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


SCHEMA_VERSION = "safe-verify-intent/v1"
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_CALLDATA_BYTES = 256 * 1024
MAX_JSON_INTEGER_DIGITS = 78  # decimal digits required for uint256
ZERO_ADDRESS = "0x" + ("0" * 40)
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
BYTES_RE = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")
HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")

DOMAIN_FIELDS = [
    {"name": "chainId", "type": "uint256"},
    {"name": "verifyingContract", "type": "address"},
]
SAFE_TX_FIELDS = [
    {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"},
    {"name": "data", "type": "bytes"},
    {"name": "operation", "type": "uint8"},
    {"name": "safeTxGas", "type": "uint256"},
    {"name": "baseGas", "type": "uint256"},
    {"name": "gasPrice", "type": "uint256"},
    {"name": "gasToken", "type": "address"},
    {"name": "refundReceiver", "type": "address"},
    {"name": "nonce", "type": "uint256"},
]
SAFE_TX_FIELD_NAMES = [field["name"] for field in SAFE_TX_FIELDS]

DOMAIN_TYPE = "EIP712Domain(uint256 chainId,address verifyingContract)"
SAFE_TX_TYPE = (
    "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
    "uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
)

SELECTOR_ERC20_TRANSFER = "0xa9059cbb"
SELECTOR_MULTISEND = "0x8d80ff0a"
SAFE_ADMIN_SELECTORS = {
    "0x0d582f13": "addOwnerWithThreshold",
    "0xf8dc5dd9": "removeOwner",
    "0xe318b52b": "swapOwner",
    "0x694e80c3": "changeThreshold",
    "0x610b5925": "enableModule",
    "0xe009cfde": "disableModule",
    "0xe19a9dd9": "setGuard",
    "0xf08a0323": "setFallbackHandler",
}


class VerificationInputError(ValueError):
    """Raised when an input is not an unambiguous v1 document."""


class DuplicateKeyError(VerificationInputError):
    """Raised when JSON contains duplicate object keys."""


class JsonArgumentParser(argparse.ArgumentParser):
    """Return command-line failures as JSON."""

    def error(self, message: str) -> None:
        emit(error_payload(message))
        raise SystemExit(2)


def _pairs_without_duplicates(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError("duplicate JSON key: %s" % key)
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise VerificationInputError("non-finite JSON number is not allowed: %s" % value)


def _parse_json_integer(value: str) -> int:
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > MAX_JSON_INTEGER_DIGITS:
        raise ValueError(
            "JSON integer exceeds %d-digit limit" % MAX_JSON_INTEGER_DIGITS
        )
    return int(value, 10)


def strict_json_loads(text: str, label: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_pairs_without_duplicates,
            parse_constant=_reject_constant,
            parse_int=_parse_json_integer,
        )
    except VerificationInputError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise VerificationInputError("%s is not valid JSON: %s" % (label, exc)) from exc


def load_json_file(path: Path, label: str) -> Any:
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise VerificationInputError("%s file does not exist: %s" % (label, resolved))
    try:
        with resolved.open("rb") as handle:
            raw = handle.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise VerificationInputError(
                "%s file exceeds %d-byte limit" % (label, MAX_JSON_BYTES)
            )
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationInputError("%s file is not valid UTF-8" % label) from exc
    return strict_json_loads(text, label)


def require_object(value: Any, label: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise VerificationInputError("%s must be a JSON object" % label)
    return value


def require_exact_keys(value: Dict[str, Any], keys: Sequence[str], label: str) -> None:
    expected = set(keys)
    actual = set(value.keys())
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing or extra:
        parts = []
        if missing:
            parts.append("missing: %s" % ", ".join(missing))
        if extra:
            parts.append("unexpected: %s" % ", ".join(extra))
        raise VerificationInputError("%s has invalid fields (%s)" % (label, "; ".join(parts)))


def normalize_address(value: Any, label: str) -> str:
    if not isinstance(value, str) or not ADDRESS_RE.fullmatch(value):
        raise VerificationInputError("%s must be a 20-byte 0x-prefixed address" % label)
    return value.lower()


def normalize_bytes(value: Any, label: str) -> str:
    if not isinstance(value, str) or not BYTES_RE.fullmatch(value):
        raise VerificationInputError("%s must be even-length 0x-prefixed bytes" % label)
    byte_length = (len(value) - 2) // 2
    if byte_length > MAX_CALLDATA_BYTES:
        raise VerificationInputError(
            "%s exceeds %d-byte calldata limit" % (label, MAX_CALLDATA_BYTES)
        )
    return value.lower()


def normalize_uint(value: Any, label: str, bits: int = 256) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise VerificationInputError("%s must be a non-negative integer" % label)
    maximum = (1 << bits) - 1
    if isinstance(value, int):
        parsed = value
    else:
        if value.startswith(("0x", "0X")):
            digits = value[2:]
            if not digits or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                raise VerificationInputError("%s contains an invalid hexadecimal integer" % label)
            if len(digits) > (bits + 3) // 4:
                raise VerificationInputError("%s is outside uint%d range" % (label, bits))
            try:
                parsed = int(digits, 16)
            except ValueError as exc:
                raise VerificationInputError(
                    "%s contains an invalid hexadecimal integer" % label
                ) from exc
        else:
            if not re.fullmatch(r"0|[1-9][0-9]*", value):
                raise VerificationInputError("%s contains an invalid decimal integer" % label)
            if len(value) > len(str(maximum)):
                raise VerificationInputError("%s is outside uint%d range" % (label, bits))
            try:
                parsed = int(value, 10)
            except ValueError as exc:
                raise VerificationInputError(
                    "%s contains an invalid decimal integer" % label
                ) from exc
    if parsed < 0 or parsed > maximum:
        raise VerificationInputError("%s is outside uint%d range" % (label, bits))
    return parsed


def normalize_transaction(value: Any, label: str) -> Dict[str, Any]:
    tx = require_object(value, label)
    require_exact_keys(tx, SAFE_TX_FIELD_NAMES, label)
    normalized = {
        "to": normalize_address(tx["to"], label + ".to"),
        "value": normalize_uint(tx["value"], label + ".value"),
        "data": normalize_bytes(tx["data"], label + ".data"),
        "operation": normalize_uint(tx["operation"], label + ".operation", bits=8),
        "safeTxGas": normalize_uint(tx["safeTxGas"], label + ".safeTxGas"),
        "baseGas": normalize_uint(tx["baseGas"], label + ".baseGas"),
        "gasPrice": normalize_uint(tx["gasPrice"], label + ".gasPrice"),
        "gasToken": normalize_address(tx["gasToken"], label + ".gasToken"),
        "refundReceiver": normalize_address(
            tx["refundReceiver"], label + ".refundReceiver"
        ),
        "nonce": normalize_uint(tx["nonce"], label + ".nonce"),
    }
    if normalized["operation"] not in (0, 1):
        raise VerificationInputError("%s.operation must be 0 (CALL) or 1 (DELEGATECALL)" % label)
    return normalized


def parse_expected(document: Any) -> Dict[str, Any]:
    expected = require_object(document, "expected")
    require_exact_keys(
        expected, ["schemaVersion", "chainId", "safeAddress", "transaction"], "expected"
    )
    if expected["schemaVersion"] != SCHEMA_VERSION:
        raise VerificationInputError(
            "expected.schemaVersion must equal %s" % SCHEMA_VERSION
        )
    return {
        "chainId": normalize_uint(expected["chainId"], "expected.chainId"),
        "safeAddress": normalize_address(expected["safeAddress"], "expected.safeAddress"),
        "transaction": normalize_transaction(expected["transaction"], "expected.transaction"),
    }


def extract_typed_data(document: Any) -> Tuple[Dict[str, Any], str, Optional[str]]:
    actual = require_object(document, "actual")
    if actual.get("method") == "eth_signTypedData_v4":
        require_exact_keys(actual, ["jsonrpc", "id", "method", "params"], "actual JSON-RPC request")
        if actual["jsonrpc"] != "2.0":
            raise VerificationInputError("actual.jsonrpc must equal 2.0")
        params = actual["params"]
        if not isinstance(params, list) or len(params) != 2:
            raise VerificationInputError("actual.params must contain [signer, typedData]")
        signer = normalize_address(params[0], "actual.params[0]")
        typed_data = params[1]
        if isinstance(typed_data, str):
            typed_data = strict_json_loads(typed_data, "actual.params[1]")
        return require_object(typed_data, "actual.params[1]"), "eth_signTypedData_v4", signer
    return actual, "typed-data", None


def parse_actual(document: Any) -> Tuple[Dict[str, Any], str, Optional[str]]:
    typed_data, kind, signer = extract_typed_data(document)
    require_exact_keys(typed_data, ["types", "primaryType", "domain", "message"], "typedData")
    if typed_data["primaryType"] != "SafeTx":
        raise VerificationInputError("typedData.primaryType must equal SafeTx")
    types = require_object(typed_data["types"], "typedData.types")
    require_exact_keys(types, ["EIP712Domain", "SafeTx"], "typedData.types")
    if types["EIP712Domain"] != DOMAIN_FIELDS:
        raise VerificationInputError("typedData.types.EIP712Domain is not the v1 Safe domain")
    if types["SafeTx"] != SAFE_TX_FIELDS:
        raise VerificationInputError("typedData.types.SafeTx is not the canonical SafeTx type")

    domain = require_object(typed_data["domain"], "typedData.domain")
    require_exact_keys(domain, ["chainId", "verifyingContract"], "typedData.domain")
    normalized = {
        "chainId": normalize_uint(domain["chainId"], "typedData.domain.chainId"),
        "safeAddress": normalize_address(
            domain["verifyingContract"], "typedData.domain.verifyingContract"
        ),
        "transaction": normalize_transaction(typed_data["message"], "typedData.message"),
    }
    return normalized, kind, signer


def _keccak_with_cast(data: bytes) -> bytes:
    cast = shutil.which("cast")
    if not cast:
        raise RuntimeError("Keccak implementation unavailable; install pycryptodome or Foundry cast")
    try:
        result = subprocess.run(
            [cast, "keccak", "0x" + data.hex()],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("cast keccak timed out after 10 seconds") from exc
    output = result.stdout.strip()
    if result.returncode != 0 or not HASH_RE.fullmatch(output):
        raise RuntimeError("cast keccak failed: %s" % (result.stderr.strip() or output))
    return bytes.fromhex(output[2:])


try:
    from Crypto.Hash import keccak as _crypto_keccak

    def keccak256(data: bytes) -> bytes:
        digest = _crypto_keccak.new(digest_bits=256)
        digest.update(data)
        return digest.digest()

except ImportError:

    def keccak256(data: bytes) -> bytes:
        return _keccak_with_cast(data)


def encode_uint(value: int) -> bytes:
    return value.to_bytes(32, byteorder="big")


def encode_address(value: str) -> bytes:
    return bytes.fromhex(value[2:]).rjust(32, b"\x00")


def safe_transaction_hash(payload: Dict[str, Any]) -> str:
    tx = payload["transaction"]
    domain_separator = keccak256(
        keccak256(DOMAIN_TYPE.encode("ascii"))
        + encode_uint(payload["chainId"])
        + encode_address(payload["safeAddress"])
    )
    struct_hash = keccak256(
        keccak256(SAFE_TX_TYPE.encode("ascii"))
        + encode_address(tx["to"])
        + encode_uint(tx["value"])
        + keccak256(bytes.fromhex(tx["data"][2:]))
        + encode_uint(tx["operation"])
        + encode_uint(tx["safeTxGas"])
        + encode_uint(tx["baseGas"])
        + encode_uint(tx["gasPrice"])
        + encode_address(tx["gasToken"])
        + encode_address(tx["refundReceiver"])
        + encode_uint(tx["nonce"])
    )
    return "0x" + keccak256(b"\x19\x01" + domain_separator + struct_hash).hex()


def display_value(value: Any) -> Any:
    if isinstance(value, int):
        return str(value)
    return value


def compare_payloads(expected: Dict[str, Any], actual: Dict[str, Any]) -> List[Dict[str, Any]]:
    differences: List[Dict[str, Any]] = []
    for field in ("chainId", "safeAddress"):
        if expected[field] != actual[field]:
            differences.append(
                {
                    "field": field,
                    "expected": display_value(expected[field]),
                    "actual": display_value(actual[field]),
                }
            )
    for field in SAFE_TX_FIELD_NAMES:
        expected_value = expected["transaction"][field]
        actual_value = actual["transaction"][field]
        if expected_value != actual_value:
            differences.append(
                {
                    "field": "transaction." + field,
                    "expected": display_value(expected_value),
                    "actual": display_value(actual_value),
                }
            )
    return differences


def _word(data: bytes, offset: int, label: str) -> bytes:
    end = offset + 32
    if end > len(data):
        raise VerificationInputError("%s is truncated" % label)
    return data[offset:end]


def decode_multisend(calldata: bytes) -> List[Dict[str, Any]]:
    body = calldata[4:]
    if len(body) < 64 or len(body) % 32 != 0:
        raise VerificationInputError("multiSend calldata is not canonical ABI encoding")
    offset = int.from_bytes(_word(body, 0, "multiSend offset"), "big")
    if offset != 32:
        raise VerificationInputError("multiSend bytes offset must equal 32")
    length = int.from_bytes(_word(body, offset, "multiSend length"), "big")
    start = offset + 32
    end = start + length
    padded_end = start + ((length + 31) // 32) * 32
    if padded_end != len(body) or end > len(body) or any(body[end:padded_end]):
        raise VerificationInputError("multiSend calldata has invalid length or padding")
    packed = body[start:end]
    calls: List[Dict[str, Any]] = []
    cursor = 0
    while cursor < len(packed):
        header_end = cursor + 85
        if header_end > len(packed):
            raise VerificationInputError("multiSend transaction header is truncated")
        operation = packed[cursor]
        to = "0x" + packed[cursor + 1 : cursor + 21].hex()
        value = int.from_bytes(packed[cursor + 21 : cursor + 53], "big")
        data_length = int.from_bytes(packed[cursor + 53 : cursor + 85], "big")
        data_end = header_end + data_length
        if data_end > len(packed):
            raise VerificationInputError("multiSend inner calldata is truncated")
        inner_data = packed[header_end:data_end]
        calls.append(
            {
                "index": len(calls),
                "operation": operation,
                "to": to,
                "value": str(value),
                "data": "0x" + inner_data.hex(),
                "selector": "0x" + inner_data[:4].hex() if len(inner_data) >= 4 else None,
            }
        )
        cursor = data_end
    if not calls:
        raise VerificationInputError("multiSend contains no transactions")
    return calls


def decode_transaction(tx: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    data = bytes.fromhex(tx["data"][2:])
    risks: List[Dict[str, Any]] = []

    if tx["operation"] == 1:
        risks.append(
            {
                "code": "OUTER_DELEGATECALL",
                "message": "delegatecall executes target code in the Safe context",
            }
        )
    if tx["gasPrice"] != 0:
        risks.append({"code": "CUSTOM_GAS_PRICE", "message": "gasPrice is non-zero"})
    if tx["gasToken"] != ZERO_ADDRESS:
        risks.append({"code": "CUSTOM_GAS_TOKEN", "message": "gasToken is non-zero"})
    if tx["refundReceiver"] != ZERO_ADDRESS:
        risks.append(
            {"code": "CUSTOM_REFUND_RECEIVER", "message": "refundReceiver is non-zero"}
        )

    if not data:
        if tx["value"] > 0:
            return {
                "kind": "native-transfer",
                "to": tx["to"],
                "amount": str(tx["value"]),
            }, risks
        risks.append(
            {"code": "EMPTY_CALL", "message": "zero-value call has empty calldata"}
        )
        return {"kind": "empty-call", "to": tx["to"]}, risks

    if len(data) < 4:
        risks.append({"code": "UNKNOWN_CALL", "message": "calldata is shorter than a selector"})
        return {"kind": "unknown", "to": tx["to"], "data": tx["data"]}, risks

    selector = "0x" + data[:4].hex()
    if selector == SELECTOR_ERC20_TRANSFER:
        if len(data) != 68 or any(data[4:16]):
            risks.append(
                {"code": "NONCANONICAL_ERC20_TRANSFER", "message": "transfer calldata is malformed"}
            )
            return {"kind": "erc20-transfer", "selector": selector, "data": tx["data"]}, risks
        if tx["value"] != 0:
            risks.append(
                {"code": "ERC20_WITH_NATIVE_VALUE", "message": "ERC-20 transfer carries native value"}
            )
        return {
            "kind": "erc20-transfer",
            "token": tx["to"],
            "recipient": "0x" + data[16:36].hex(),
            "amount": str(int.from_bytes(data[36:68], "big")),
            "selector": selector,
        }, risks

    if selector == SELECTOR_MULTISEND:
        decoded = {"kind": "multisend", "target": tx["to"], "selector": selector}
        try:
            calls = decode_multisend(data)
            decoded["calls"] = calls
            if any(call["operation"] == 1 for call in calls):
                risks.append(
                    {
                        "code": "NESTED_DELEGATECALL",
                        "message": "multiSend contains an inner delegatecall",
                    }
                )
            if any(call["operation"] not in (0, 1) for call in calls):
                risks.append(
                    {"code": "INVALID_INNER_OPERATION", "message": "multiSend has an unknown operation"}
                )
            if any(
                call["data"] != "0x"
                and call["selector"] not in (SELECTOR_ERC20_TRANSFER, SELECTOR_MULTISEND)
                and call["selector"] not in SAFE_ADMIN_SELECTORS
                for call in calls
            ):
                risks.append(
                    {"code": "UNKNOWN_INNER_CALL", "message": "multiSend contains unknown calldata"}
                )
        except VerificationInputError as exc:
            decoded["decodeError"] = str(exc)
            risks.append({"code": "MALFORMED_MULTISEND", "message": str(exc)})
        risks.append(
            {
                "code": "UNVERIFIED_MULTISEND_TARGET",
                "message": "v1 does not prove that the target contains trusted MultiSend code",
            }
        )
        return decoded, risks

    if selector in SAFE_ADMIN_SELECTORS:
        method = SAFE_ADMIN_SELECTORS[selector]
        risks.append(
            {
                "code": "SAFE_CONFIGURATION_CHANGE",
                "message": "%s changes Safe authority or configuration" % method,
            }
        )
        return {
            "kind": "safe-admin-call",
            "target": tx["to"],
            "method": method,
            "selector": selector,
            "data": tx["data"],
        }, risks

    risks.append(
        {"code": "UNKNOWN_CALL", "message": "selector %s is not decoded by v1" % selector}
    )
    return {
        "kind": "unknown",
        "target": tx["to"],
        "selector": selector,
        "data": tx["data"],
    }, risks


def error_payload(message: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "operation": "verify-intent",
        "verdict": "ERROR",
        "verified": False,
        "signing_authorized": False,
        "exit_code": 2,
        "error": message,
    }


def verify(expected_document: Any, actual_document: Any) -> Dict[str, Any]:
    expected = parse_expected(expected_document)
    actual, actual_kind, signer = parse_actual(actual_document)
    differences = compare_payloads(expected, actual)
    expected_hash = safe_transaction_hash(expected)
    actual_hash = safe_transaction_hash(actual)
    decoded, risks = decode_transaction(actual["transaction"])
    hash_match = expected_hash == actual_hash

    if differences or not hash_match:
        verdict = "MISMATCH"
        exit_code = 1
    elif risks:
        verdict = "UNVERIFIABLE"
        exit_code = 3
    else:
        verdict = "MATCH"
        exit_code = 0

    payload: Dict[str, Any] = {
        "ok": verdict == "MATCH",
        "operation": "verify-intent",
        "verdict": verdict,
        "verified": verdict == "MATCH",
        "signing_authorized": False,
        "exit_code": exit_code,
        "hashes": {
            "expected": expected_hash,
            "actual": actual_hash,
            "match": hash_match,
        },
        "differences": differences,
        "decoded": decoded,
        "risks": risks,
        "actual_kind": actual_kind,
        "warnings": [
            "A MATCH is evidence of byte-for-byte intent equality, not authorization to sign.",
            "Expected intent and actual typed data must come from independent trust paths.",
        ],
    }
    if signer is not None:
        payload["signer"] = signer
    return payload


def emit(payload: Dict[str, Any]) -> None:
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        description="Compare independently approved Safe intent with wallet EIP-712 signing data."
    )
    parser.add_argument("--expected", required=True, type=Path, help="approved v1 intent JSON")
    parser.add_argument(
        "--actual", required=True, type=Path, help="wallet typed data or eth_signTypedData_v4 JSON"
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    expected_path = args.expected.expanduser().resolve()
    actual_path = args.actual.expanduser().resolve()
    try:
        expected_document = load_json_file(expected_path, "expected")
        actual_document = load_json_file(actual_path, "actual")
        payload = verify(expected_document, actual_document)
        payload["sources"] = {
            "expected": str(expected_path),
            "actual": str(actual_path),
        }
    except (VerificationInputError, OSError, RuntimeError) as exc:
        payload = error_payload(str(exc))
    emit(payload)
    return int(payload["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
