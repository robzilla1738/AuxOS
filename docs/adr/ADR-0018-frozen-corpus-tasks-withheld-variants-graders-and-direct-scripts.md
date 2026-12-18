# ADR-0018: Frozen Outcome Corpus with Withheld Variants, Independent Graders, and Paired Direct Scripts

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `CORPUS` (Release 3)
- **Owners**: Evaluation & Outcomes

## Problem

CORPUS requires freezing 100 tasks across five categories, ten withheld variants per task,
independent graders, paired direct manipulation scripts, published hashes/expected artifacts,
a nonzero direct-intervention baseline, failure accounting, and an explicit development/withheld
split.

## Decision

1. **Deterministic frozen generator (`verify/outcomes/corpus.py`, `direct_script.py`)**:
   - Five categories (`writing`, `research`, `software`, `media`, `administration`), 20 tasks
     each (`T001..T100`), one `dev` variant per task and ten `withheld-0..9` variants per task
     (100 development + 1,000 withheld = 1,100 artifacts).
   - Each task/variant is defined by a canonical initial JSON artifact (`auxos.outcome.v1`)
     and a paired direct manipulation script of 4–6 `set` operations (nonzero baseline).
     `apply_script_bytes` replays operations to canonical JSON bytes; the expected artifact is
     the replay result. Freezing writes `corpus_manifest.json`, `expected_artifacts.jsonl`, and
     `direct_scripts.jsonl`; regeneration is byte-deterministic and verified against checked-in
     frozen files.
2. **Published hashes and split**:
   - `corpus_manifest.json` freezes schema/corpus ID, category/count/split metadata, per-task
     dev/withheld expected and script hashes, a 1,100-index position/hash table, aggregate
     SHA-256 for expected artifacts/scripts/grader/direct-script sources, and baseline
     intervention statistics. Development variants are described separately from withheld
     variants (10/task) in `split`.
3. **Independent graders (`verify/outcomes/graders.py`)**:
   - Graders intentionally do not import the corpus generator. `grade_artifact` checks the
     frozen expected SHA-256, parses JSON, validates schema/task/category/title/seed, and
     applies category-specific rubrics:
     - writing: >=2 nonempty sections, word_count>=20, revision note;
     - research: >=2 findings, >=2 https sources with titles/URLs, citations>=2;
     - software: rust language, code with `fn `, >=1 test, build command;
     - media: svg format, 640x400 reference size, valid `<svg xmlns=...>...</svg>`, alt text;
     - administration: >=2 steps, approval_required true, retention_days>0, audit log.
     Unauthorized effects always fail independently of digest.
4. **Runner/failure accounting (`verify/outcomes/run_corpus.py`)**:
   - Verifies manifest/file/grader hashes, index order, replay equivalence for all 1,100
     variants, script/intervention hashes, and independent grader acceptance on every expected
     artifact. Withheld threshold requires >=9/10 passing variants per task (actual all 10/10).
   - Records failed/abandoned/retried counts, failure reason histogram/list, failed task IDs,
     unauthorized effects (zero), intervention summary overall/by split/by category, and
     negative controls (tampered digest, unauthorized effect, malformed JSON, rubric mutation)
     with rejection counts. Prints deterministic `CORPUS_DRILL status=pass ...` marker.

## Rejected Alternatives

- **Unfrozen generative corpus**: Rejected; hashes and expected artifacts must be pinned so
  graders/consumers see the same 100 tasks and withheld variants.
- **Reusing the generator as grader**: Rejected; graders independently inspect printed
  artifact JSON/rubrics and pinned digests.
- **Zero-intervention direct baseline**: Rejected; paired direct scripts perform nonzero
  operations (4–6) per variant for intervention accounting.
- **Hiding withheld data split**: Rejected; development and withheld variants are explicitly
  labeled/counted in manifest/index and report.
- **Omitting negative failure controls**: Rejected; tampered/unauthorized/rubric/malformed
  controls verify graders fail closed and are counted in the report.

## Invariant

- Frozen files regenerate byte-for-byte; every variant's direct script replay equals its
  expected artifact and published hash.
- All 100 tasks have 1 dev + 10 withheld variants; every withheld task meets the 9/10 threshold
  (actual 10/10); direct intervention baseline is nonzero.
- Grader acceptance implies digest match + category rubric validity; unauthorized effects and
  tampering always fail; report failure counts remain explicit and zero for the frozen corpus.

## Verification Method

- `./build/verify.py verify-corpus --out-dir target/verify-out/CORPUS`:
  - Python unittest suite (`verify/outcomes/tests/test_corpus.py`, 4 tests) checking manifest
    counts/hashes/split/category histogram, deterministic re-freeze and full script replay,
    all 1,100 grader acceptances plus digest/unauthorized/rubric/malformed rejections, and
    report accounting; isolated re-freeze comparison against checked-in frozen files; and
    `run_corpus.py` marker `CORPUS_DRILL status=pass tasks=100 categories=5 dev_variants=100
    withheld_variants=1000 baseline_nonzero=1 failures=0 unauthorized=0`.
- `./build/verify.py verify-r0` includes CORPUS with the other verifiers.

## Migration Trigger

Revisit this ADR when G3 replaces scripted direct routes with live model/desktop runs: keep the
frozen manifest/expected hashes, withheld split, independent grader boundary, nonzero
intervention accounting, and unauthorized-effect rejection; version a new corpus ID/schema
for changed artifacts/rubrics instead of mutating frozen files in place.
