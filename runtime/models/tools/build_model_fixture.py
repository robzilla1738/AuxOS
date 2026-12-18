#!/usr/bin/env python3
"""Deterministically generate the signed local CPU fixture model artifacts for LOCAL."""

from __future__ import annotations

import argparse
import hashlib
import hmac
from pathlib import Path
import struct

VOCAB = [
    "<bos>",
    "report",
    ":",
    "local",
    "cpu",
    "summary",
    "sources",
    "alpha",
    "beta",
    "gamma",
    "delta",
    "only",
    "granted",
    "verified",
    "none",
    "<eos>",
]
VOCAB_COUNT = len(VOCAB)
BOS = 0
SOURCES_TOKEN = 6
FEATURE_RANGE = range(7, 11)
NONE_TOKEN = 14
EOS = 15
MAX_GENERATE = 16

TEST_SIGNING_KEY = b"\xa5" * 32
RUNTIME_ID = "auxos-local-cpu-runtime-v1"
RUNTIME_IDENTITY = RUNTIME_ID.encode("ascii") + b"\x00"
MODEL_ID = "auxos-local-cpu-fixture-v1"
TOKENIZER_ID = "auxos-local-tokenizer-v1"
LICENSE_ID = "auxos-local-fixture-license-v1"
EVALUATION_SET_ID = "auxos-local-fixed-eval-v1"

LICENSE_TEXT = (
    "AuxOS Local CPU Fixture Model License v1\n"
    "TEST FIXTURE ONLY: deterministic quantized transition weights for offline LOCAL verification.\n"
    "No production model weights are included.\n"
)

EVAL_CASES = [
    ("alpha beta", [1, 2, 3, 4, 5, 6, 7, 11, 12, 13]),
    ("beta beta", [1, 2, 3, 4, 5, 6, 8, 11, 12, 13]),
    ("gamma delta gamma", [1, 2, 3, 4, 5, 6, 9, 11, 12, 13]),
    ("delta", [1, 2, 3, 4, 5, 6, 10, 11, 12, 13]),
    ("unrecognized input", [1, 2, 3, 4, 5, 6, 14, 11, 12, 13]),
]


def build_transition() -> list[list[int]]:
    weights = [[0 for _ in range(VOCAB_COUNT)] for _ in range(VOCAB_COUNT)]
    chain = [
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 4),
        (4, 5),
        (5, 6),
        (6, NONE_TOKEN),
        (7, 11),
        (8, 11),
        (9, 11),
        (10, 11),
        (14, 11),
        (11, 12),
        (12, 13),
        (13, EOS),
    ]
    for src, dst in chain:
        weights[src][dst] = 1
    return weights


def source_feature_counts(text: bytes) -> list[int]:
    counts = [0] * VOCAB_COUNT
    word = bytearray()
    def flush() -> None:
        if not word:
            return
        token = word.decode("ascii")
        for idx in FEATURE_RANGE:
            if token == VOCAB[idx]:
                counts[idx] += 1
        word.clear()
    for byte in text:
        if (65 <= byte <= 90) or (97 <= byte <= 122) or (48 <= byte <= 57):
            word.append(byte + 32 if 65 <= byte <= 90 else byte)
        else:
            flush()
    flush()
    return counts


def next_token(weights: list[list[int]], last: int, counts: list[int]) -> int:
    best = 0
    best_score = -10**9
    for token in range(VOCAB_COUNT):
        score = weights[last][token]
        if last == SOURCES_TOKEN and token in FEATURE_RANGE:
            score += counts[token] * 2
        if score > best_score:
            best_score = score
            best = token
    return best


def generate_tokens(weights: list[list[int]], text: bytes) -> list[int]:
    counts = source_feature_counts(text)
    out: list[int] = []
    last = BOS
    for _ in range(MAX_GENERATE):
        token = next_token(weights, last, counts)
        if token == EOS:
            break
        out.append(token)
        last = token
    return out


def encode_model(weights: list[list[int]]) -> bytes:
    out = bytearray(b"AUXMOD01")
    out += struct.pack("<HH", 1, VOCAB_COUNT)
    for row in weights:
        for value in row:
            out += struct.pack("<h", value)
    return bytes(out)


def encode_tokenizer() -> bytes:
    out = bytearray(b"AUXTOK01")
    out += struct.pack("<HH", 1, VOCAB_COUNT)
    for token in VOCAB:
        raw = token.encode("ascii")
        assert 0 < len(raw) <= 16
        out.append(len(raw))
        out += raw
    return bytes(out)


def encode_eval_set() -> bytes:
    out = bytearray(b"AUXEVAL1")
    out += struct.pack("<HH", 1, len(EVAL_CASES))
    for prompt, expected in EVAL_CASES:
        raw = prompt.encode("ascii")
        out.append(len(raw))
        out += raw
        out.append(len(expected))
        out += bytes(expected)
    return bytes(out)


def encode_eval_results(results: list[list[int]]) -> bytes:
    out = bytearray(b"AUXRES01")
    out += struct.pack("<HH", 1, len(results))
    for tokens in results:
        out.append(len(tokens))
        out += bytes(tokens)
    return bytes(out)


def build_fixtures() -> dict[str, bytes]:
    weights = build_transition()
    model_bytes = encode_model(weights)
    tokenizer_bytes = encode_tokenizer()
    eval_set_bytes = encode_eval_set()
    license_bytes = LICENSE_TEXT.encode("ascii")
    results = []
    for prompt, expected in EVAL_CASES:
        actual = generate_tokens(weights, prompt.encode("ascii"))
        assert actual == expected, (prompt, actual, expected)
        results.append(actual)
    results_bytes = encode_eval_results(results)
    runtime_sha = hashlib.sha256(RUNTIME_IDENTITY).hexdigest()
    body_lines = [
        "schema=1",
        f"model_id={MODEL_ID}",
        f"tokenizer_id={TOKENIZER_ID}",
        f"runtime_id={RUNTIME_ID}",
        f"license_id={LICENSE_ID}",
        f"evaluation_set_id={EVALUATION_SET_ID}",
        f"weights_sha256={hashlib.sha256(model_bytes).hexdigest()}",
        f"tokenizer_sha256={hashlib.sha256(tokenizer_bytes).hexdigest()}",
        f"runtime_sha256={runtime_sha}",
        f"license_sha256={hashlib.sha256(license_bytes).hexdigest()}",
        f"evaluation_set_sha256={hashlib.sha256(eval_set_bytes).hexdigest()}",
        f"evaluation_results_sha256={hashlib.sha256(results_bytes).hexdigest()}",
        "signature_scheme=hmac-sha256",
    ]
    body = ("\n".join(body_lines) + "\n").encode("ascii")
    signature = hmac.new(TEST_SIGNING_KEY, body, hashlib.sha256).hexdigest()
    manifest = body + f"signature={signature}\n".encode("ascii")
    return {
        "model_weights.bin": model_bytes,
        "tokenizer.bin": tokenizer_bytes,
        "license.txt": license_bytes,
        "evaluation_set.bin": eval_set_bytes,
        "evaluation_results.bin": results_bytes,
        "manifest.txt": manifest,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=None, help="Output directory for fixture files")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify checked-in fixtures are byte-identical to deterministic regeneration",
    )
    args = parser.parse_args()
    fixtures = build_fixtures()
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        for name, data in fixtures.items():
            (args.out / name).write_bytes(data)
        print(f"wrote {len(fixtures)} LOCAL fixture artifacts to {args.out}")
        return 0
    default_dir = Path(__file__).resolve().parent.parent / "fixtures"
    if args.check:
        for name, data in fixtures.items():
            path = default_dir / name
            if not path.is_file() or path.read_bytes() != data:
                raise SystemExit(f"LOCAL fixture mismatch: {name}")
        print(
            "LOCAL fixtures deterministic: "
            + " ".join(f"{name}:{hashlib.sha256(data).hexdigest()[:12]}" for name, data in sorted(fixtures.items()))
        )
        return 0
    print(
        "LOCAL fixture build definitions: "
        f"vocab={VOCAB_COUNT} cases={len(EVAL_CASES)} key=test-fixture-only"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
