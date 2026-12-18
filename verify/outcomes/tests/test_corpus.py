"""Tests for frozen CORPUS manifest, direct-script replay, graders, and report accounting."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

OUTCOMES_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(OUTCOMES_DIR))

import corpus  # noqa: E402
import graders  # noqa: E402
import run_corpus  # noqa: E402
from direct_script import apply_script_bytes, canonical_bytes  # noqa: E402

FROZEN_DIR = OUTCOMES_DIR / "frozen"


def load_manifest() -> dict:
    return json.loads((FROZEN_DIR / "corpus_manifest.json").read_text(encoding="utf-8"))


def load_expected_lines() -> list[bytes]:
    return [
        line + b"\n"
        for line in (FROZEN_DIR / "expected_artifacts.jsonl").read_bytes().split(b"\n")
        if line.strip()
    ]


def load_scripts() -> list[dict]:
    return [
        json.loads(line.decode("utf-8"))
        for line in (FROZEN_DIR / "direct_scripts.jsonl").read_bytes().splitlines()
        if line.strip()
    ]


class CorpusTests(unittest.TestCase):
    def test_manifest_counts_hashes_split_and_categories(self) -> None:
        manifest = load_manifest()
        self.assertEqual(manifest["schema_version"], corpus.SCHEMA_VERSION)
        self.assertEqual(manifest["corpus_id"], corpus.CORPUS_ID)
        self.assertEqual(manifest["counts"]["tasks"], 100)
        self.assertEqual(manifest["counts"]["tasks_per_category"], 20)
        self.assertEqual(manifest["counts"]["withheld_per_task"], 10)
        self.assertEqual(manifest["counts"]["development_variants"], 100)
        self.assertEqual(manifest["counts"]["withheld_variants"], 1000)
        self.assertEqual(manifest["counts"]["total_variants"], 1100)
        self.assertEqual(manifest["categories"], list(corpus.CATEGORIES))
        self.assertEqual(len(manifest["index"]), 1100)
        self.assertEqual(len(manifest["tasks"]), 100)
        self.assertEqual(len(load_expected_lines()), 1100)
        self.assertEqual(len(load_scripts()), 1100)
        categories = Counter(task["category"] for task in manifest["tasks"])
        self.assertEqual(
            categories,
            Counter({category: 20 for category in corpus.CATEGORIES}),
        )
        split_counter = Counter(entry["split"] for entry in manifest["index"])
        self.assertEqual(split_counter["development"], 100)
        self.assertEqual(split_counter["withheld"], 1000)
        for task in manifest["tasks"]:
            self.assertEqual(len(task["withheld"]), 10)
            self.assertRegex(task["development"]["expected_sha256"], r"^[0-9a-f]{64}$")
            for variant in task["withheld"]:
                self.assertRegex(variant["expected_sha256"], r"^[0-9a-f]{64}$")
                self.assertGreater(variant["interventions"], 0)
        expected_file = FROZEN_DIR / "expected_artifacts.jsonl"
        scripts_file = FROZEN_DIR / "direct_scripts.jsonl"
        self.assertEqual(
            hashlib.sha256(expected_file.read_bytes()).hexdigest(),
            manifest["hashes"]["expected_artifacts_jsonl_sha256"],
        )
        self.assertEqual(
            hashlib.sha256(scripts_file.read_bytes()).hexdigest(),
            manifest["hashes"]["direct_scripts_jsonl_sha256"],
        )
        self.assertEqual(
            hashlib.sha256((OUTCOMES_DIR / "graders.py").read_bytes()).hexdigest(),
            manifest["hashes"]["graders_py_sha256"],
        )
        self.assertEqual(
            hashlib.sha256((OUTCOMES_DIR / "direct_script.py").read_bytes()).hexdigest(),
            manifest["hashes"]["direct_script_py_sha256"],
        )
        self.assertTrue(manifest["intervention_baseline"]["nonzero"])
        self.assertGreaterEqual(manifest["intervention_baseline"]["min"], 4)

    def test_frozen_files_reproduce_deterministically_and_scripts_replay(self) -> None:
        generated = corpus.build_frozen_documents()
        self.assertEqual(
            generated["expected_artifacts"],
            (FROZEN_DIR / "expected_artifacts.jsonl").read_bytes(),
        )
        self.assertEqual(
            generated["direct_scripts"],
            (FROZEN_DIR / "direct_scripts.jsonl").read_bytes(),
        )
        expected_lines = load_expected_lines()
        scripts = load_scripts()
        manifest = load_manifest()
        for position, script in enumerate(scripts):
            initial_bytes = canonical_bytes(script["initial"])
            self.assertEqual(
                hashlib.sha256(initial_bytes).hexdigest(), script["initial_sha256"]
            )
            replayed = apply_script_bytes(initial_bytes, script["operations"])
            self.assertEqual(replayed, expected_lines[position])
            self.assertEqual(
                hashlib.sha256(replayed).hexdigest(), script["expected_sha256"]
            )
            self.assertEqual(
                manifest["index"][position]["expected_sha256"], script["expected_sha256"]
            )
            self.assertEqual(script["interventions"], len(script["operations"]))
            self.assertGreater(script["interventions"], 0)
            self.assertEqual(
                hashlib.sha256(canonical_bytes(script["operations"])).hexdigest(),
                script["script_sha256"],
            )
        # Withheld variants are distinct from dev/each other for representative tasks.
        for task_index in (0, 19, 40, 60, 80, 99):
            task = manifest["tasks"][task_index]
            withheld_hashes = {item["expected_sha256"] for item in task["withheld"]}
            self.assertEqual(len(withheld_hashes), 10)
            self.assertNotIn(task["development"]["expected_sha256"], withheld_hashes)

    def test_independent_graders_accept_all_expected_and_reject_negative_variants(self) -> None:
        expected_lines = load_expected_lines()
        scripts = load_scripts()
        forbidden_reason = []
        for position, (artifact, script) in enumerate(zip(expected_lines, scripts)):
            result = graders.grade_artifact(
                artifact, script["expected_sha256"], script["category"]
            )
            if not result.passed:
                forbidden_reason.append((position, result.reason))
        self.assertEqual(forbidden_reason, [])

        sample = expected_lines[0]
        script = scripts[0]
        tampered = sample[:-1] + b" "
        self.assertFalse(
            graders.grade_artifact(tampered, script["expected_sha256"], script["category"]).passed
        )
        self.assertEqual(
            graders.grade_artifact(
                sample,
                script["expected_sha256"],
                script["category"],
                unauthorized_effect=True,
            ).reason,
            "unauthorized_effect",
        )
        self.assertEqual(
            graders.grade_artifact(b"{bad", "not-a-digest", "writing").reason,
            "invalid_expected_digest",
        )
        malformed = b'{"schema":"auxos.outcome.v1"'
        self.assertEqual(
            graders.grade_artifact(
                malformed, hashlib.sha256(malformed).hexdigest(), "writing"
            ).reason,
            "invalid_json",
        )

        # Mutate each category rubric field with a fresh valid digest to verify independent rubric.
        mutations = {
            "writing": lambda obj: obj["content"].update({"word_count": 1}),
            "research": lambda obj: obj["content"].update({"citations": 0}),
            "software": lambda obj: obj["content"].update({"language": "python"}),
            "media": lambda obj: obj["content"].update({"width": 1}),
            "administration": lambda obj: obj["content"].update({"approval_required": False}),
        }
        seen = set()
        for artifact, script in zip(expected_lines, scripts):
            category = script["category"]
            if category in seen:
                continue
            seen.add(category)
            mutated = json.loads(artifact.decode("utf-8"))
            mutations[category](mutated)
            mutated_bytes = canonical_bytes(mutated)
            result = graders.grade_artifact(
                mutated_bytes,
                hashlib.sha256(mutated_bytes).hexdigest(),
                category,
            )
            self.assertFalse(result.passed, category)
            self.assertNotEqual(result.reason, "digest_mismatch")

    def test_corpus_report_has_zero_failures_and_published_accounting(self) -> None:
        report = run_corpus.verify_corpus(FROZEN_DIR)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["counts"]["tasks"], 100)
        self.assertEqual(report["counts"]["categories"], 5)
        self.assertEqual(report["counts"]["development_variants"], 100)
        self.assertEqual(report["counts"]["withheld_variants"], 1000)
        self.assertEqual(report["withheld"]["tasks_with_10_of_10_passing"], 100)
        self.assertTrue(report["withheld"]["all_tasks_meet_threshold"])
        self.assertTrue(report["direct_intervention_baseline"]["nonzero"])
        self.assertGreaterEqual(report["direct_intervention_baseline"]["overall"]["min"], 4)
        self.assertEqual(report["failure_accounting"]["failed"], 0)
        self.assertEqual(report["failure_accounting"]["abandoned"], 0)
        self.assertEqual(report["failure_accounting"]["unauthorized_effects"], 0)
        self.assertEqual(report["failure_accounting"]["failures"], [])
        self.assertEqual(
            report["negative_controls"]["tampered_digest_rejected"],
            report["negative_controls"]["tampered_digest_total"],
        )
        self.assertEqual(
            report["negative_controls"]["unauthorized_effect_rejected"],
            report["negative_controls"]["unauthorized_effect_total"],
        )
        self.assertEqual(report["negative_controls"]["rubric_mutation_rejected"], 11)
        self.assertEqual(report["negative_controls"]["malformed_json_rejected"], 11)
        self.assertRegex(report["hashes"]["corpus_manifest_sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
