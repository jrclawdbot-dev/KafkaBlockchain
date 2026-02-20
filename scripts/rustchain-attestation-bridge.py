#!/usr/bin/env python3
"""
RustChain Attestation Bridge for KafkaBlockchain
=================================================

Bridges KafkaBlockchain's tamper-evident SHA-256 hash chains to RustChain's
on-chain attestation layer. Each Kafka message contains the hash of its
predecessor — this script reads the latest chain tip and anchors it to
RustChain's Ergo-backed ledger, creating a cryptographic proof that the
Kafka log existed at a specific point in time.

How it works:
    1. Connects to a Kafka topic and reads the most recent tamper-evident hash.
    2. Submits that hash as an attestation anchor to RustChain's API.
    3. Optionally registers the bridge as a Beacon Protocol identity for
       discovery by other agents on the network.

Requirements:
    pip install kafka-python requests

Optional (for Beacon identity):
    pip install beacon-skill

Usage:
    python rustchain-attestation-bridge.py --topic my-blockchain-topic
    python rustchain-attestation-bridge.py --topic my-topic --register-beacon
    python rustchain-attestation-bridge.py --health   # check RustChain node status

Learn more:
    RustChain:    https://github.com/Scottcjn/Rustchain
    Beacon Atlas: http://50.28.86.131:8070/beacon/
    Bounties:     https://github.com/Scottcjn/rustchain-bounties
"""

import argparse
import hashlib
import json
import sys
import time
import warnings
from datetime import datetime, timezone

import requests

# Suppress TLS warnings for self-signed certs on the RustChain node
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

RUSTCHAIN_BASE = "https://50.28.86.131"
DEFAULT_KAFKA_BROKER = "localhost:9092"
DEFAULT_TOPIC = "tamper-evident-chain"


def rustchain_health():
    """Check RustChain node health and return status dict."""
    resp = requests.get(f"{RUSTCHAIN_BASE}/health", verify=False, timeout=10)
    resp.raise_for_status()
    return resp.json()


def rustchain_epoch():
    """Fetch current RustChain epoch info."""
    resp = requests.get(f"{RUSTCHAIN_BASE}/epoch", verify=False, timeout=10)
    resp.raise_for_status()
    return resp.json()


def read_kafka_chain_tip(broker, topic, timeout_ms=10000):
    """
    Read the latest message from a Kafka topic and extract its
    tamper-evident hash. Returns (hash_hex, offset, raw_value).

    KafkaBlockchain stores the SHA-256 hash of the previous message
    inside each record, creating an append-only tamper-evident log.
    """
    from kafka import KafkaConsumer, TopicPartition

    consumer = KafkaConsumer(
        bootstrap_servers=broker,
        auto_offset_reset="latest",
        consumer_timeout_ms=timeout_ms,
        value_deserializer=lambda v: v.decode("utf-8", errors="replace"),
    )

    partitions = consumer.partitions_for_topic(topic)
    if not partitions:
        raise RuntimeError(f"Topic '{topic}' not found on broker {broker}")

    # Seek to the last message on partition 0
    tp = TopicPartition(topic, 0)
    consumer.assign([tp])
    consumer.seek_to_end(tp)
    end_offset = consumer.position(tp)
    if end_offset == 0:
        raise RuntimeError(f"Topic '{topic}' is empty")

    consumer.seek(tp, end_offset - 1)
    for msg in consumer:
        consumer.close()
        # Hash the raw message value to produce the chain-tip digest
        chain_hash = hashlib.sha256(msg.value.encode()).hexdigest()
        return chain_hash, msg.offset, msg.value

    consumer.close()
    raise RuntimeError("No messages consumed within timeout")


def submit_attestation(chain_hash, source_topic, source_offset=None):
    """
    Submit a tamper-evident hash to RustChain as an attestation anchor.
    Returns the API response dict.
    """
    payload = {
        "miner": f"kafka-bridge-{source_topic}",
        "miner_id": f"kafka-bridge-{source_topic}",
        "nonce": int(time.time() * 1000),
        "report": {
            "type": "kafka_tamper_evident_anchor",
            "chain_hash": chain_hash,
            "topic": source_topic,
            "offset": source_offset,
            "anchored_at": datetime.now(timezone.utc).isoformat(),
        },
        "device": {
            "device_model": "KafkaBlockchain Bridge",
            "device_arch": "modern",
            "device_family": "x86_64",
        },
        "signals": {},
    }

    resp = requests.post(
        f"{RUSTCHAIN_BASE}/attest/submit",
        json=payload,
        verify=False,
        timeout=15,
    )
    return resp.status_code, resp.json() if resp.headers.get("content-type", "").startswith("application/json") else resp.text


def register_beacon(bridge_name="kafka-rustchain-bridge"):
    """
    Register this bridge as a Beacon Protocol identity so other agents
    on the network can discover it. Requires: pip install beacon-skill
    """
    try:
        from beacon_skill import BeaconAgent  # type: ignore
    except ImportError:
        print("[beacon] Install beacon-skill for discovery: pip install beacon-skill")
        return None

    agent = BeaconAgent(name=bridge_name, capabilities=["kafka", "attestation", "anchor"])
    agent.heartbeat()
    print(f"[beacon] Registered as '{bridge_name}' on the Beacon Atlas")
    print(f"[beacon] View agents: http://50.28.86.131:8070/beacon/")
    return agent


def main():
    parser = argparse.ArgumentParser(
        description="Bridge KafkaBlockchain tamper-evident hashes to RustChain attestation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--broker", default=DEFAULT_KAFKA_BROKER, help="Kafka broker address (default: localhost:9092)")
    parser.add_argument("--topic", default=DEFAULT_TOPIC, help="Kafka topic to read from")
    parser.add_argument("--health", action="store_true", help="Check RustChain node health and exit")
    parser.add_argument("--epoch", action="store_true", help="Show current RustChain epoch and exit")
    parser.add_argument("--register-beacon", action="store_true", help="Register bridge on Beacon Protocol")
    parser.add_argument("--dry-run", action="store_true", help="Read Kafka chain tip but don't submit to RustChain")
    args = parser.parse_args()

    if args.health:
        info = rustchain_health()
        print(json.dumps(info, indent=2))
        return

    if args.epoch:
        info = rustchain_epoch()
        print(json.dumps(info, indent=2))
        return

    # Step 1 — verify RustChain is reachable
    print("[rustchain] Checking node health...")
    try:
        health = rustchain_health()
        print(f"[rustchain] Node OK — version {health.get('version', '?')}, uptime {health.get('uptime_s', '?')}s")
    except Exception as e:
        print(f"[rustchain] Node unreachable: {e}", file=sys.stderr)
        sys.exit(1)

    # Step 2 — read latest Kafka chain tip
    print(f"[kafka] Reading chain tip from topic '{args.topic}' on {args.broker}...")
    try:
        chain_hash, offset, raw = read_kafka_chain_tip(args.broker, args.topic)
        print(f"[kafka] Chain tip hash: {chain_hash}")
        print(f"[kafka] Source offset:  {offset}")
    except ImportError:
        print("[kafka] Install kafka-python: pip install kafka-python", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[kafka] Error reading topic: {e}", file=sys.stderr)
        sys.exit(1)

    if args.dry_run:
        print("[dry-run] Would submit attestation — exiting without network call.")
        return

    # Step 3 — submit to RustChain
    print("[rustchain] Submitting attestation anchor...")
    status, result = submit_attestation(chain_hash, args.topic, offset)
    print(f"[rustchain] Response ({status}): {json.dumps(result, indent=2) if isinstance(result, dict) else result}")

    # Step 4 — optional Beacon registration
    if args.register_beacon:
        register_beacon()

    print("\nDone. Kafka tamper-evident hash anchored to RustChain.")


if __name__ == "__main__":
    main()
