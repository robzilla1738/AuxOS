# AuxOS Release 3 — Frozen CORPUS Outcome Benchmark (`verify/outcomes`)

Stdlib-only Python benchmark implementing task **CORPUS** (Release 3): 100 frozen tasks across
five categories, one development variant per task plus ten withheld variants per task
(1,100 artifacts), paired direct manipulation scripts, independent category graders, published
hashes/expected artifacts, nonzero direct-intervention baselines, failure accounting, and an
explicit development/withheld split.

## Corpus Layout

| Path | Role |
| --- | --- |
| `corpus.py` | Deterministic generator/freezer: 20 tasks each in `writing`, `research`, `software`, `media`, `administration`; builds initial artifacts + paired direct scripts, replays scripts to derive expected artifacts, writes manifest/hashes. |
| `direct_script.py` | Paired direct manipulation script executor (`set` ops on canonical JSON artifacts); canonical JSON bytes used for every digest. |
| `graders.py` | Independent category graders (does not import the generator): verifies frozen SHA-256 plus writing/research/software/media/administration rubric and rejects unauthorized effects. |
| `run_corpus.py` | Replays all 1,100 scripts, independently grades every expected artifact, runs tampered/unauthorized/rubric/malformed negative controls, and publishes the failure/accounting report. |
| `frozen/corpus_manifest.json` | Frozen schema/corpus ID, categories, counts, split descriptions, intervention baseline, file/hash pins, 1,100-index list, and 100 per-task dev + 10 withheld hashes. |
| `frozen/expected_artifacts.jsonl` | Frozen canonical expected artifact bytes (1,100 lines: 100 dev + 1,000 withheld). |
| `frozen/direct_scripts.jsonl` | Frozen initial artifacts, operations, intervention counts, and initial/expected/script hashes (1,100 lines). |
| `tests/test_corpus.py` | Frozen counts/hashes/split checks, deterministic regeneration/script replay, all-artifact grader acceptance + negative controls, and report accounting checks. |

## Published Split & Baseline

- Development split: 100 variants (one `dev` per task), used for authoring/grading.
- Withheld split: 1,000 variants (ten `withheld-0..9` per task); report verifies every task has
  10/10 passing withheld variants (threshold >= 9/10).
- Paired direct baseline: every variant has a nonzero direct manipulation script
  (4..6 interventions depending on task/category), recorded per task/variant and summarized by
  split/category in the report.
- Failure accounting: `run_corpus.py` records failed/abandoned/retried counts, failure reasons,
  failed task IDs, unauthorized effects (zero), withheld threshold status, and negative-control
  rejection counts.

## Verification

```sh
./build/verify.py verify-corpus --out-dir target/verify-out/CORPUS
python3 -B -m unittest discover -s verify/outcomes/tests -v
python3 -B verify/outcomes/corpus.py --out /tmp/auxos-corpus-freeze
python3 -B verify/outcomes/run_corpus.py --frozen verify/outcomes/frozen --report /tmp/auxos-corpus-report.json
```

`verify-corpus` also re-freezes the corpus into an isolated temp directory and requires
byte-identical manifest/expected/scripts against the checked-in frozen files. It prints:

```
CORPUS_DRILL status=pass tasks=100 categories=5 dev_variants=100 withheld_variants=1000 baseline_nonzero=1 failures=0 unauthorized=0
```

## Temporary Scaffolding / Removal Plan

This frozen corpus is the Release 3 utility evaluation harness; it uses deterministic offline
artifact transforms rather than a live model or UI, matching the CORPUS contract while the
G3 integration consumes the same manifest/expected hashes and graders. When G3 runs live
intent/desktop workflows, keep the frozen manifest/hash/split/grader independence and replace
the direct script executor with the real paired direct manipulation adapter while preserving
failure/unauthorized-effect accounting.
