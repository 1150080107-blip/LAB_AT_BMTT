"""
demo.py - DT109 Transparency Log end-to-end demo.

Run (PowerShell, inside ATBMMT/, venv activated):
    python demo.py

Steps:
    1. Create artifact file + compute SHA-256 from real content.
    2. Generate RSA-2048 keypair (simulate builder + monitor).
    3. Create ArtifactRecord + sign with private key.
    4. Append to TransparencyLog, get Merkle root.
    5. Monitor signs checkpoint (trust anchor).
    6. Verify fully: signature + inclusion proof + trust anchor -> PASSED.
    7. Tamper: change 'builder' field -> FAILED (detected).
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "src"))

import dataclasses
import datetime
import hashlib
import os

from provenance_log.crypto import generate_rsa_keypair
from provenance_log.log import TransparencyLog, sign_checkpoint
from provenance_log.record import ArtifactRecord, sign_record
from provenance_log.verifier import Verifier

SEP = "=" * 58


def title(n, text):
    print(f"\n{SEP}\n  Step {n}: {text}\n{SEP}")


def main():
    print(f"\n{SEP}")
    print("  DT109 - Transparency Log Demo")
    print("  Build artifact provenance using Merkle tree (RFC 6962)")
    print(SEP)

    # --- Step 1: Create artifact file + SHA-256 ---
    title(1, "Create artifact file + compute SHA-256 from content")
    content = b"Hello DT109 provenance log demo - build artifact sample " * 4
    with open("demo_artifact.bin", "wb") as f:
        f.write(content)
    artifact_sha256 = hashlib.sha256(content).hexdigest()
    print(f"  File         : demo_artifact.bin ({len(content)} bytes)")
    print(f"  SHA-256      : {artifact_sha256}")

    # --- Step 2: Generate keypair ---
    title(2, "Generate RSA-2048 keypair (simulate builder + monitor)")
    priv, pub = generate_rsa_keypair()
    print("  RSA-2048 keypair generated OK")
    print("  [real world: private key stored securely, public key published]")

    # --- Step 3: Create + sign record ---
    title(3, "Create ArtifactRecord + sign with RSA-2048 PSS")
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = ArtifactRecord(
        artifact_id="demo-app-1.0.0",
        artifact_hash=f"sha256:{artifact_sha256}",
        builder="student@dt109",
        source_commit="git:" + "a" * 40,
        build_command="make release",
        timestamp=ts,
    )
    signed = sign_record(record, priv, "rsa-pss-sha256")
    print(f"  artifact_id  : {signed.artifact_id}")
    print(f"  artifact_hash: sha256:{artifact_sha256[:20]}...")
    print(f"  builder      : {signed.builder}")
    print(f"  timestamp    : {signed.timestamp}")
    print(f"  signature    : {signed.signature[:28]}... (256 bytes, base64)")
    print(f"  alg          : {signed.signature_alg}")

    # --- Step 4: Append to log, get Merkle root ---
    title(4, "Append to TransparencyLog -> compute Merkle root")
    log = TransparencyLog()
    entry = log.append(signed)
    print(f"  index        : {entry.index}")
    print(f"  tree_size    : {entry.tree_size}")
    print(f"  leaf_hash    : {entry.leaf_hash.hex()[:28]}...")
    print(f"  Merkle root  : {log.root().hex()[:28]}...")

    # --- Step 5: Monitor signs checkpoint ---
    title(5, "Monitor signs checkpoint (creates trust anchor)")
    cp = sign_checkpoint(1, log.root(1), priv,
                         algorithm="rsa-pss-sha256", timestamp=ts)
    print(f"  tree_size    : {cp.tree_size}")
    print(f"  root         : {cp.root.hex()[:28]}...")
    print(f"  signature    : {cp.signature[:28]}...")
    print("  [Verifier only trusts roots found in valid checkpoints]")

    # --- Step 6: Verify fully ---
    title(6, "Full verify: record sig + inclusion proof + trust anchor")
    verifier = Verifier()
    ok_cp = verifier.add_trusted_checkpoint(cp, pub)
    proof = log.inclusion_proof(0, 1)
    ok = verifier.verify_inclusion(
        signed, 0, 1, proof, log.root(1), public_key=pub
    )
    print(f"  Checkpoint verified   : {'OK' if ok_cp else 'FAIL'}")
    print(f"  Proof length (hashes) : {len(proof)} (1-leaf tree -> empty proof)")
    print()
    if ok:
        print("  >>> VERIFY PASSED <<<")
    else:
        print("  >>> VERIFY FAILED <<<")

    # --- Step 7: Tamper detection ---
    title(7, "Tamper: change 'builder' to 'attacker' -> detect?")
    tampered = dataclasses.replace(signed, builder="attacker@evil")
    ok_tamper = verifier.verify_inclusion(
        tampered, 0, 1, proof, log.root(1), public_key=pub
    )
    print(f"  builder (original): {signed.builder}")
    print(f"  builder (tampered): {tampered.builder}")
    print()
    if not ok_tamper:
        print("  >>> VERIFY FAILED  <-- TAMPER DETECTED <<<")
    else:
        print("  >>> VERIFY PASSED  (NOT detected!) <<<")

    # --- Summary ---
    print(f"\n{SEP}")
    print("  SUMMARY")
    print(SEP)
    print(f"  [Step 6] Verify valid record   : {'PASSED' if ok else 'FAILED'}")
    print(f"  [Step 7] Verify tampered record: {'FAILED (detected)' if not ok_tamper else 'PASSED (NOT detected)'}")
    print()
    print("  Three properties demonstrated:")
    print("  (1) Integrity  : Merkle tree + inclusion proof")
    print("  (2) Authenticity: RSA-2048 PSS signature")
    print("  (3) Immutability: trust anchor (signed checkpoint)")
    print()

    # Cleanup
    if os.path.exists("demo_artifact.bin"):
        os.remove("demo_artifact.bin")
    print("  [demo_artifact.bin removed]")
    print(f"{SEP}\n")


if __name__ == "__main__":
    main()
