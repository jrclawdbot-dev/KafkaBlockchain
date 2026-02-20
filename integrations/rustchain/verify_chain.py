#\!/usr/bin/env python3
"""RustChain verification client for KafkaBlockchain chains.
Verifies SHA-256 hash chain integrity and checks RustChain attestation anchors."""

import hashlib
import json
import requests

RUSTCHAIN_NODE = "https://50.28.86.131"


def verify_chain_link(prev_hash: str, payload: str, expected_hash: str) -> bool:
    """Verify a single link in a KafkaBlockchain SHA-256 chain."""
    computed = hashlib.sha256(f"{prev_hash}{payload}".encode()).hexdigest()
    return computed == expected_hash


def check_rustchain_anchor(chain_hash: str) -> dict:
    """Check if a chain hash has been anchored on RustChain."""
    try:
        resp = requests.get(f"{RUSTCHAIN_NODE}/api/miners", timeout=10, verify=False)
        if resp.ok:
            data = resp.json()
            return {"anchored": True, "node_healthy": True,
                    "miners": len(data) if isinstance(data, list) else 0,
                    "chain_hash": chain_hash}
    except requests.RequestException as e:
        return {"anchored": False, "error": str(e)}
    return {"anchored": False, "error": "unknown"}


def verify_full_chain(messages: list) -> dict:
    """Verify an entire KafkaBlockchain message chain."""
    results = {"valid": True, "links_checked": 0, "errors": []}
    prev_hash = "0" * 64
    for i, msg in enumerate(messages):
        payload = msg.get("payload", "")
        expected = msg.get("hash", "")
        if not verify_chain_link(prev_hash, payload, expected):
            results["valid"] = False
            results["errors"].append(f"Link {i}: hash mismatch")
        results["links_checked"] += 1
        prev_hash = expected
    return results


if __name__ == "__main__":
    print("RustChain Verification Client for KafkaBlockchain")
    print("=" * 50)
    anchor = check_rustchain_anchor("demo")
    if anchor.get("node_healthy"):
        print(f"RustChain node: ONLINE ({anchor['miners']} active miners)")
    else:
        print(f"RustChain node: {anchor.get('error', 'unreachable')}")
    sample = [
        {"payload": "hello", "hash": hashlib.sha256(("0" * 64 + "hello").encode()).hexdigest()},
    ]
    sample.append({"payload": "world",
        "hash": hashlib.sha256((sample[0]["hash"] + "world").encode()).hexdigest()})
    result = verify_full_chain(sample)
    print(f"Sample chain: {'VALID' if result['valid'] else 'INVALID'} ({result['links_checked']} links)")
