import json
from pathlib import Path
import sys
import unittest

PROOFS_DIR = Path(__file__).resolve().parent.parent / "proofs"
if str(PROOFS_DIR) not in sys.path:
    sys.path.insert(0, str(PROOFS_DIR))

import recheck


class RecheckDriftTests(unittest.TestCase):
    def test_smt_encoding_and_release_constant_drift_is_rejected(self) -> None:
        root = Path(__file__).resolve().parents[3]
        manifest = json.loads(
            (PROOFS_DIR / "definitions.json").read_text(encoding="utf-8")
        )
        checked = recheck.check_pinned_definitions(root, manifest)
        report, _model = recheck.load_model(
            root, manifest, checked["extracted"], checked["smt_constants"]
        )
        self.assertEqual(report["valid_transitions_checked"], 22)
        self.assertEqual(report["mechanized_violations"], 0)

        drifted_phase = dict(checked["smt_constants"])
        drifted_phase["P_MIGRATED"] = "99"
        with self.assertRaises(SystemExit):
            recheck.load_model(root, manifest, checked["extracted"], drifted_phase)

        drifted_release = dict(checked["smt_constants"])
        drifted_release["V2_MAX_SCHEMA"] = "3"
        with self.assertRaises(SystemExit):
            recheck.load_model(root, manifest, checked["extracted"], drifted_release)


if __name__ == "__main__":
    unittest.main()
