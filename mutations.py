# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Mutation testing as evidence: break a property on purpose, name the test that dies.

Run: python3 mutations.py

Each mutation is applied to a copy of the tree, the whole suite runs there, and
the first failing test is recorded. A mutation that no test kills is a property
this repository does not actually verify, and the table says so instead of
claiming it.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent

MUTATIONS = [
    (
        "drop the post-quantum shared secret from the KEM combiner",
        "test_the_published_ciphertext_decapsulates_to_the_published_secret",
        "xzprv_pq/hybrid.py",
        "        classical_ss,\n        bytes(pq_ss),\n        ciphertext.classical,",
        "        classical_ss,\n        ciphertext.classical,",
        "        classical_ss,\n        bytes(pq_ss),\n        ciphertext.classical,",
        "        classical_ss,\n        ciphertext.classical,",
    ),
    (
        "drop both public keys from the KEM combiner",
        "test_the_published_ciphertext_decapsulates_to_the_published_secret",
        "xzprv_pq/hybrid.py",
        "        public_key.classical,\n        public_key.post_quantum,\n    )",
        "        b\"\",\n        b\"\",\n    )",
        "        classical_pk,\n        secret_key.post_quantum_public,\n    )",
        "        b\"\",\n        b\"\",\n    )",
    ),
    (
        "drop both public keys from the signed digest",
        "test_the_signed_digest_binds_the_keys_and_the_message",
        "xzprv_pq/hybrid.py",
        "    for part in (context, public_key.classical, public_key.post_quantum, message):",
        "    for part in (message,):",
        None,
        None,
    ),
    (
        "skip the post-quantum signature half",
        "test_a_tampered_post_quantum_signature_fails",
        "xzprv_pq/hybrid.py",
        "    try:\n        accepted = ml_dsa_65.verify(",
        "    return True\n    try:\n        accepted = ml_dsa_65.verify(",
        None,
        None,
    ),
    (
        "skip the classical signature half",
        "test_a_tampered_classical_signature_fails",
        "xzprv_pq/hybrid.py",
        "    bound = _bound_message(public_key, message, context)\n",
        "    bound = _bound_message(public_key, message, context)\n    return True\n",
        None,
        None,
    ),
    (
        "remove the length prefixes from the combiner",
        "test_the_combiner_uses_the_kem_label_and_length_prefixes",
        "xzprv_pq/hybrid.py",
        "        digest.update(len(part).to_bytes(4, \"big\"))\n        digest.update(part)\n    return digest.digest()",
        "        digest.update(part)\n    return digest.digest()",
        None,
        None,
    ),
    (
        "swap the combiner's domain label",
        "test_the_combiner_uses_the_kem_label_and_length_prefixes",
        "xzprv_pq/hybrid.py",
        "    digest.update(KEM_LABEL)",
        "    digest.update(SIGN_LABEL)",
        None,
        None,
    ),
    (
        "degrade the combiner to the classical half alone",
        "test_the_combiner_uses_the_kem_label_and_length_prefixes",
        "xzprv_pq/hybrid.py",
        "    digest.update(KEM_LABEL)",
        "    return parts[0][:32]\n    digest.update(KEM_LABEL)",
        None,
        None,
    ),
    (
        "trust the stored KEM post-quantum public half instead of checking it",
        "test_a_stored_kem_post_quantum_public_key_that_does_not_match_is_refused",
        "xzprv_pq/hybrid.py",
        "    if _ml_kem_public_inside(secret_key.post_quantum) != secret_key.post_quantum_public:",
        "    if False:",
        None,
        None,
    ),
    (
        "trust the stored signing post-quantum public half instead of checking it",
        "test_a_stored_signing_post_quantum_public_key_that_does_not_match_is_refused",
        "xzprv_pq/hybrid.py",
        "    _check_signing_public_matches(secret_key)",
        "    pass",
        None,
        None,
    ),
    (
        "accept a falsy verifier return as success",
        "test_every_falsy_verifier_return_is_a_refusal",
        "xzprv_pq/hybrid.py",
        "    return accepted is None or accepted is True",
        "    return accepted is not False",
        None,
        None,
    ),
    (
        "pass a bytearray context straight to the library",
        "test_a_bytearray_context_signs_and_verifies_like_bytes",
        "xzprv_pq/hybrid.py",
        "    return bytes(context)",
        "    return context",
        None,
        None,
    ),
    (
        "remove the algorithm-identifier check in the parser",
        "test_a_relabelled_component_is_refused",
        "xzprv_pq/encoding.py",
        "        found = int.from_bytes(data[offset : offset + 2], \"big\")\n        if found != algorithm:",
        "        found = int.from_bytes(data[offset : offset + 2], \"big\")\n        if False:",
        None,
        None,
    ),
    (
        "remove the type-byte check in the parser",
        "test_a_blob_with_the_wrong_type_byte_is_refused_even_when_its_lengths_fit",
        "xzprv_pq/encoding.py",
        "    if data[1] != value_type:",
        "    if False:",
        None,
        None,
    ),
    (
        "remove the ML-KEM coefficient check",
        "test_a_coefficient_at_the_modulus_is_refused",
        "xzprv_pq/encoding.py",
        "        if first >= ML_KEM_MODULUS or second >= ML_KEM_MODULUS:",
        "        if False:",
        None,
        None,
    ),
    (
        "remove the all-zero checks on an ML-KEM public key",
        "test_an_all_zero_key_is_refused",
        "xzprv_pq/encoding.py",
        "    if not any(encoded):\n        raise ValueError(\"an ML-KEM public key may not encode an all-zero vector\")\n",
        "",
        None,
        None,
    ),
    (
        "remove the all-zero seed check on an ML-KEM public key",
        "test_an_all_zero_seed_is_refused",
        "xzprv_pq/encoding.py",
        "    if not any(seed):\n        raise ValueError(\"an ML-KEM public key may not have an all-zero seed\")\n",
        "",
        None,
        None,
    ),
    (
        "accept an all-zero post-quantum half at encapsulation",
        "test_encapsulating_to_an_all_zero_post_quantum_half_is_refused",
        "xzprv_pq/hybrid.py",
        "    if not any(public_key.post_quantum):\n        raise ValueError(\"an ML-KEM public key may not be all zeros\")\n",
        "",
        None,
        None,
    ),
    (
        "let to_bytes() serialise a half of the wrong length",
        "test_a_signature_with_an_empty_half_does_not_serialise",
        "xzprv_pq/hybrid.py",
        "        if len(part) != expected:\n            raise ValueError(\n                f\"a {value} needs a {label} half of {expected} bytes, got {len(part)}\"\n            )",
        "        if len(part) != expected:\n            pass",
        None,
        None,
    ),
    (
        "index the component-length table without a guard",
        "test_an_unknown_algorithm_identifier_is_a_value_error",
        "xzprv_pq/encoding.py",
        "    expected = COMPONENT_LENGTHS.get((value_type, algorithm))\n    if expected is None:\n        raise ValueError(\n            f\"a {_type_name(value_type)} has no component 0x{algorithm:04x}: \"\n            \"that pair is not part of this specification\"\n        )\n    return expected",
        "    return COMPONENT_LENGTHS[(value_type, algorithm)]",
        None,
        None,
    ),
    (
        "swallow every exception in the demo's KEM tamper check again",
        "test_an_unexpected_error_is_not_swallowed_as_a_refusal",
        "xzprv_pq/demo.py",
        "        except ValueError:\n            outcomes.append",
        "        except Exception:\n            outcomes.append",
        None,
        None,
    ),
]


def apply(tree: Path, mutation) -> bool:
    _, _expected, relative, first_old, first_new, second_old, second_new = mutation
    path = tree / relative
    text = path.read_text(encoding="utf-8")
    if first_old not in text:
        return False
    text = text.replace(first_old, first_new, 1)
    if second_old is not None:
        if second_old not in text:
            return False
        text = text.replace(second_old, second_new, 1)
    path.write_text(text, encoding="utf-8")
    return True


def run(tree: Path) -> tuple[bool, set[str]]:
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."],
        cwd=tree,
        capture_output=True,
        text=True,
    )
    failures = set(re.findall(r"^(?:FAIL|ERROR): (\S+)", result.stderr, re.M))
    return result.returncode != 0, failures


def baseline_ok(tree: Path) -> bool:
    return run(tree)[0] is False


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "tree"
        shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("__pycache__", ".git"))
        if not baseline_ok(tree):
            print("the suite fails before any mutation; fix that first")
            return 1
    rows = []
    for mutation in MUTATIONS:
        name = mutation[0]
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "tree"
            shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("__pycache__", ".git"))
            expected = mutation[1]
            if not apply(tree, mutation):
                rows.append((name, "mutation did not apply", expected))
                continue
            killed, failures = run(tree)
        if not killed:
            rows.append((name, "SURVIVED", expected))
        elif expected in failures:
            rows.append((name, "killed", expected))
        else:
            rows.append((name, "killed by another test", expected))

    width = max(len(row[0]) for row in rows)
    print(f"{'mutation':{width}}  {'result':8}  test that killed it")
    for name, verdict, test in rows:
        print(f"{name:{width}}  {verdict:8}  {test}")
    survivors = [row for row in rows if row[1] != "killed"]
    print()
    print(f"{len(rows) - len(survivors)} of {len(rows)} mutations killed by the test named for them")
    if survivors:
        print("Not killed by the named test:")
        for name, verdict, expected in survivors:
            print(f"  - {name}: {verdict} (expected {expected})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
