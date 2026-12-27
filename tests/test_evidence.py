import json

import pytest

from desk.evidence import Case, EvidenceError


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "web.log"
    path.write_text("line one\n")
    return path


@pytest.fixture
def case(tmp_path, source):
    case = Case.open_new(tmp_path / "case", "Analyst", "Test")
    case.collect(source, "Analyst")
    return case


def rewrite(case, entries):
    case.log.write_text("".join(json.dumps(entry) + "\n" for entry in entries))


def test_untouched_case_has_no_problems(case):
    assert case.problems() == []


def test_changed_file_is_noticed(case):
    (case.files / "web.log").write_text("line 0ne\n")
    assert case.problems() == ["web.log was changed after it was collected"]


def test_missing_and_added_files_are_noticed(case):
    (case.files / "web.log").rename(case.files / "other.log")
    assert case.problems() == ["web.log is missing", "other.log is not in the custody log"]


def test_edited_custody_entry_is_noticed(case):
    entries = case.entries()
    entries[0]["person"] = "Someone else"
    rewrite(case, entries)
    assert any("entry 1" in problem for problem in case.problems())


def test_removed_custody_entry_is_noticed(case):
    case.transfer("Analyst", "Legal counsel", "Review")
    entries = case.entries()
    rewrite(case, [entries[0], entries[2]])
    assert any("entry 2" in problem for problem in case.problems())


def test_removing_the_last_entry_needs_the_fingerprint_noted_elsewhere(case):
    noted = case.record("Analyst", "examined", "Test")["fingerprint"]
    rewrite(case, case.entries()[:-1])
    assert case.problems() == []
    assert case.problems(expected_last=noted) == ["the last custody entry is not the one noted elsewhere"]


def test_evidence_is_never_overwritten(case, source):
    source.write_text("new content\n")
    with pytest.raises(EvidenceError):
        case.collect(source, "Analyst")
    with pytest.raises(EvidenceError):
        Case.open_new(case.folder, "Analyst", "Again")


def test_legal_hold_blocks_deletion_until_lifted(case):
    case.place_hold("Legal counsel", "Expected lawsuit")
    with pytest.raises(EvidenceError):
        case.dispose("Analyst", "Clean-up")
    assert (case.files / "web.log").exists()
    case.lift_hold("Legal counsel", "Closed")
    case.dispose("Analyst", "Clean-up")
    assert not case.files.exists()
    assert case.problems() == []
