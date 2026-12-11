import json
import os
import re

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DASH = os.path.join(REPO, "deploy", "receiver", "splunk", "wd2l-health-dashboard.json")
DOC = os.path.join(REPO, "docs", "operations", "state-of-health.md")


def load():
    with open(DASH, encoding="utf-8") as f:
        return json.load(f)


def test_references_resolve_and_everything_is_placed():
    d = load()
    ds, viz = d["dataSources"], d["visualizations"]
    for vid, v in viz.items():
        for ref in v.get("dataSources", {}).values():
            assert ref in ds, (vid, ref)
    for k, s in ds.items():
        if s["type"] == "ds.chain":
            assert s["options"]["extend"] in ds, k
        else:
            q = s["options"]["query"]
            assert "index=wd2l" in q or "index=enclave1" in q or "tstats" in q, k
    width = d["layout"]["options"]["width"]
    placed = {b["item"] for b in d["layout"]["structure"]}
    assert set(viz) <= placed
    for b in d["layout"]["structure"]:
        p = b["position"]
        assert 0 <= p["x"] and p["x"] + p["w"] <= width, b["item"]


def test_every_chain_base_keeps_its_fields():
    """#203: a base search that returns raw events hands its chains only the fields it names, so
    `| head 1` alone left every chained panel empty. Each base must keep or make its fields."""
    ds = load()["dataSources"]
    bases = {s["options"]["extend"] for s in ds.values() if s["type"] == "ds.chain"}
    assert bases
    for b in sorted(bases):
        cmds = [c.strip().split(" ")[0] for c in ds[b]["options"]["query"].split("|")[1:]]
        assert set(cmds) & {"fields", "table", "stats", "timechart", "chart", "tstats"}, (b, cmds)


def test_dashboard_panels_match_the_state_of_health_page():
    with open(DOC, encoding="utf-8") as f:
        doc_titles = set(re.findall(r"^\| *\d+[a-z]? *\| \*\*(.+?)\*\* \|", f.read(), re.M))
    titles = {v["title"] for v in load()["visualizations"].values() if v.get("title")}
    assert doc_titles and titles == doc_titles, (sorted(doc_titles - titles), sorted(titles - doc_titles))


def test_only_the_review_panel_reads_the_audit_index():
    d = load()
    readers = [k for k, s in d["dataSources"].items()
               if "wd2l_audit" in s["options"].get("query", "")]
    assert readers == ["ds_audit_review"]


def test_audit_tile_takes_each_side_only_from_its_own_sourcetype():
    """Final review I6: a record on the sender's sourcetype can't stand in for the receiver."""
    q = load()["dataSources"]["ds_audit"]["options"]["query"]
    assert "(sourcetype=wd2l:health component!=sender)" in q
    assert "(sourcetype=wd2l:sender:health component=sender)" in q


def test_reconciliation_tile_without_records_is_unknown_not_ok():
    """Final review Minor 5: "0 of 0 balanced" must not show green."""
    q = load()["dataSources"]["ds_reconcile"]["options"]["query"]
    assert 'state=if(streams=0,"UNKNOWN",' in q


def test_single_values_colour_every_state_their_source_can_emit():
    viz = load()["visualizations"]
    expected = {
        "viz_status": {"OK", "AMBER", "RED", "UNKNOWN"},
        "viz_time": {"OK", "ALARM", "UNKNOWN"},
        "viz_reconcile": {"OK", "RED", "UNKNOWN"},
        "viz_audit": {"OK", "RED"},
    }
    for vid, states in expected.items():
        matches = {m["match"] for m in viz[vid]["context"]["statusColors"]}
        assert states <= matches, (vid, sorted(states - matches))


def test_an_accepted_loss_is_not_red_and_not_called_balanced():
    """#259: a stream whose every gap is accepted counts toward OK, shown apart from balanced."""
    ds = load()["dataSources"]
    q = ds["ds_reconcile"]["options"]["query"]
    assert "latest(all_gaps_accepted) as a by stream" in q
    assert 'case(b="true","balanced",a="true","accepted",true(),"bad")' in q
    assert 'if(balanced+accepted=streams,"OK","RED")' in q
    table = ds["ds_reconcile_table"]["options"]["query"]
    assert "latest(gaps_accepted) as accepted_gaps" in table
    assert "loss_accepted" in ds["ds_audit_review"]["options"]["query"]
