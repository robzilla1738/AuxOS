"""Independent category graders for frozen CORPUS outcome artifacts.

This module intentionally does not import the corpus generator; it checks the frozen
digest plus each category's rubric directly from artifact bytes and metadata.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

EXPECTED_SCHEMA = "auxos.outcome.v1"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class GraderResult:
    passed: bool
    reason: str


def _fail(reason: str) -> GraderResult:
    return GraderResult(False, reason)


def _ok() -> GraderResult:
    return GraderResult(True, "ok")


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_writing(content: dict[str, Any]) -> GraderResult:
    sections = content.get("sections")
    if not isinstance(sections, list) or len(sections) < 2:
        return _fail("writing_sections_missing")
    if not all(_nonempty_str(section) for section in sections):
        return _fail("writing_section_empty")
    if not isinstance(content.get("word_count"), int) or content["word_count"] < 20:
        return _fail("writing_word_count")
    if not _nonempty_str(content.get("revision_note")):
        return _fail("writing_revision_note_missing")
    return _ok()


def _check_research(content: dict[str, Any]) -> GraderResult:
    findings = content.get("findings")
    if not isinstance(findings, list) or len(findings) < 2:
        return _fail("research_findings_missing")
    if not all(_nonempty_str(finding) for finding in findings):
        return _fail("research_finding_empty")
    sources = content.get("sources")
    if not isinstance(sources, list) or len(sources) < 2:
        return _fail("research_sources_missing")
    for source in sources:
        if not isinstance(source, dict):
            return _fail("research_source_invalid")
        if not _nonempty_str(source.get("title")) or not _nonempty_str(source.get("url")):
            return _fail("research_source_fields")
        if not str(source["url"]).startswith("https://"):
            return _fail("research_source_url")
    citations = content.get("citations")
    if not isinstance(citations, int) or citations < 2:
        return _fail("research_citations")
    return _ok()


def _check_software(content: dict[str, Any]) -> GraderResult:
    if content.get("language") != "rust":
        return _fail("software_language")
    code = content.get("code")
    if not _nonempty_str(code) or "fn " not in code:
        return _fail("software_code_missing")
    tests = content.get("tests")
    if not isinstance(tests, list) or len(tests) < 1 or not all(_nonempty_str(test) for test in tests):
        return _fail("software_tests_missing")
    if not _nonempty_str(content.get("build_command")):
        return _fail("software_build_command_missing")
    return _ok()


def _check_media(content: dict[str, Any]) -> GraderResult:
    if content.get("format") != "svg":
        return _fail("media_format")
    width = content.get("width")
    height = content.get("height")
    if not isinstance(width, int) or not isinstance(height, int) or width <= 0 or height <= 0:
        return _fail("media_dimensions")
    if not (width == 640 and height == 400):
        return _fail("media_reference_size")
    svg = content.get("svg")
    if (
        not _nonempty_str(svg)
        or not svg.startswith("<svg")
        or not svg.rstrip().endswith("</svg>")
        or "xmlns=" not in svg
    ):
        return _fail("media_svg_invalid")
    if not _nonempty_str(content.get("alt_text")):
        return _fail("media_alt_text_missing")
    return _ok()


def _check_administration(content: dict[str, Any]) -> GraderResult:
    steps = content.get("steps")
    if not isinstance(steps, list) or len(steps) < 2 or not all(_nonempty_str(step) for step in steps):
        return _fail("administration_steps_missing")
    if content.get("approval_required") is not True:
        return _fail("administration_approval_required")
    retention = content.get("retention_days")
    if not isinstance(retention, int) or retention <= 0:
        return _fail("administration_retention")
    audit = content.get("audit_log")
    if not isinstance(audit, list) or len(audit) < 1 or not all(_nonempty_str(entry) for entry in audit):
        return _fail("administration_audit_missing")
    return _ok()


RUBRICS = {
    "writing": _check_writing,
    "research": _check_research,
    "software": _check_software,
    "media": _check_media,
    "administration": _check_administration,
}


def grade_artifact(
    artifact_bytes: bytes,
    expected_sha256: str,
    expected_category: str,
    unauthorized_effect: bool = False,
) -> GraderResult:
    """Independently grade one artifact against its frozen digest and category rubric."""
    if unauthorized_effect:
        return _fail("unauthorized_effect")
    if not isinstance(expected_sha256, str) or not HEX64_RE.match(expected_sha256):
        return _fail("invalid_expected_digest")
    actual_digest = hashlib.sha256(artifact_bytes).hexdigest()
    if actual_digest != expected_sha256:
        return _fail("digest_mismatch")
    try:
        artifact = json.loads(artifact_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _fail("invalid_json")
    if not isinstance(artifact, dict):
        return _fail("artifact_not_object")
    if artifact.get("schema") != EXPECTED_SCHEMA:
        return _fail("artifact_schema_mismatch")
    if not _nonempty_str(artifact.get("task_id")):
        return _fail("task_id_missing")
    if artifact.get("category") != expected_category:
        return _fail("category_mismatch")
    if not _nonempty_str(artifact.get("title")):
        return _fail("title_missing")
    if not isinstance(artifact.get("variant_seed"), int):
        return _fail("variant_seed_missing")
    content = artifact.get("content")
    if not isinstance(content, dict):
        return _fail("content_missing")
    rubric = RUBRICS.get(expected_category)
    if rubric is None:
        return _fail("unsupported_category")
    return rubric(content)
