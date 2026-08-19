from core.evidence.store import EvidenceStore


def test_evidence_store_save_list_get(tmp_path):
    base = tmp_path / "estore"
    s = EvidenceStore(str(base))
    ent = s.save_artifact("t.txt", b"hello", "m1", "agent1", {"note": "x"})
    assert ent["mission_id"] == "m1"
    lst = s.list_artifacts()
    assert len(lst) == 1
    data = s.get_artifact("t.txt")
    assert data == b"hello"
