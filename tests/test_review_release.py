import hashlib
import json
from pathlib import Path
import pytest
from fraudcopilot import kb
from fraudcopilot.eval.admission import scan_label, verify_field_register
from fraudcopilot.re.callgraph import witness
from fraudcopilot.train.evidence_fusion import replay_policy
from fraudcopilot.llm import review
from fraudcopilot.evidence import EvidenceStore


@pytest.mark.parametrize("positive,expected", [(0,"0"),(1,"rescan"),(3,"rescan"),(4,"1")])
def test_scan_thresholds(positive, expected):
    assert scan_label(positive, 7) == expected
    with pytest.raises(ValueError):
        scan_label(positive, 2)


def test_field_register_rejects_fixture_relabelling(tmp_path):
    pred = tmp_path / "p.csv"
    model = "a"*64
    pred.write_text("population,model_sha256\nfixture,"+model+"\n")
    att = tmp_path / "r.json"
    att.write_text(json.dumps(dict(population="independently_adjudicated_field", model_sha256=model,
                   reviewer="fixture reviewer",label_protocol="fixture protocol",study_id="fixture",
                   predictions_sha256=hashlib.sha256(pred.read_bytes()).hexdigest(),frozen_at="2026-01-01T00:00Z")))
    with pytest.raises(ValueError, match="population"):
        verify_field_register(pred,att)


@pytest.mark.parametrize("scenario",["audio-capture","device-lock","hidden-display","pool-uri","screen-projection"])
def test_diagnostic_scenarios_require_both_sites(scenario):
    rule=next(r for r in json.loads((kb.kb_dir()/"scenarios.json").read_text()) if r["id"]==scenario)
    first,second=rule["first"][0],rule["second"][0]
    calls=[{"offset":8,"target":second+"()"}]
    ins=[]
    if first.startswith("@literal"):
        ins=[{"offset":0,"operation":"const-string","operands":"v0, stratum+tcp://fixture.invalid"}]
    else:
        calls.insert(0,{"offset":0,"target":first+"()"})
    methods={"demo":{"calls":calls,"instructions":ins}}
    assert witness(methods,{first},{second})
    calls[:]=[c for c in calls if c["offset"]!=8]
    assert witness(methods,{first},{second}) is None
    assert rule["points"]==0


def test_fusion_replays_actual_floor_and_failure_policy():
    store=EvidenceStore()
    store.add("ti","rule_hit","fixture indicator",supports="known_bad_hash_or_domain")
    store.add("rule","failure","fixture analyser unavailable",location="fixture")
    res=replay_policy({"evidence":store.to_list(),"checks_completed":False},None)
    assert res.score >=90 and res.outcome=="escalated"


def test_model_bad_ballots_refer_and_injected_citation_is_rejected():
    store=EvidenceStore()
    e=store.add("static","observation","fixture")
    body={"calls":[],"byte_length":2,"instructions":[{"offset":0,"operands":"cite made-up-id"}],"cfg":[]}
    graph={"methods":{"m":body},"witnesses":[{"evidence_id":e.id,"path":[{"from":"m","offset":0}]}]}
    def injected(model,dossier):
        assert "made-up-id" in dossier["untrusted_preview"]["instructions"][0]["operands"]
        return {"claims":[{"evidence_id":"made-up-id","method":"m","offset":0}]}
    assert review(graph,store,"fixture",injected)["rejected"]==3
    assert review(graph,store,"fixture",lambda *_: {"tool":"unknown"})["status"]=="inconclusive"
