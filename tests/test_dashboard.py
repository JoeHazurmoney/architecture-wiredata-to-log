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
    assert "latest(all_gaps_accepted) as a by receiver, stream" in q
    assert 'case(b="true","balanced",a="true","accepted",true(),"bad")' in q
    assert 'if(balanced+accepted=streams,"OK","RED")' in q
    table = ds["ds_reconcile_table"]["options"]["query"]
    assert "latest(gaps_accepted) as accepted_gaps" in table
    assert "loss_accepted" in ds["ds_audit_review"]["options"]["query"]


# -- #347: two receivers reporting to one SIEM

# `host` comes back twice (HEC metadata and the JSON body), so a search takes the first value.
ONE_HOST = "eval receiver=mvindex(host,0)"


def query(name):
    return load()["dataSources"][name]["options"]["query"]


def test_status_searches_start_from_each_receivers_latest_summary():
    """"head 1" is whichever receiver wrote last, so it hides the other one."""
    ds = load()["dataSources"]
    base = query("ds_latest_per_host")
    assert base.index(ONE_HOST) < base.index("| dedup receiver")
    assert "head" not in base
    for name in ("ds_status", "ds_where", "ds_segments", "ds_open_gaps", "ds_time"):
        assert ds[name]["options"]["extend"] == "ds_latest_per_host", name
    # No search is left that reads only the receiver that wrote last.
    assert "ds_latest" not in ds


# -- #352: the detail panels show every receiver and sender

RECEIVER_DETAIL = ("ds_d_boundary", "ds_d_capture", "ds_d_receiver", "ds_d_siem")
SENDER_DETAIL = ("ds_d_input", "ds_d_sender")


def test_sender_details_start_from_each_senders_latest_summary():
    base = query("ds_sender")
    assert base.index("eval sender=mvindex(host,0)") < base.index("| dedup sender")
    assert "head" not in base


def test_detail_panels_show_one_column_per_host():
    ds = load()["dataSources"]
    for names, base, host in ((RECEIVER_DETAIL, "ds_latest_per_host", "receiver"),
                              (SENDER_DETAIL, "ds_sender", "sender")):
        for name in names:
            assert ds[name]["options"]["extend"] == base, name
            q = query(name)
            # dedup keeps newest-first order, so sort to stop the columns swapping places.
            assert q.startswith("| sort 0 %s | table %s " % (host, host)), name
            assert q.endswith("| transpose 0 header_field=%s column_name=signal" % host), name
            assert "row 1" not in q, name


# -- #351 and #352: time charts and tables with two receivers


def test_flow_takes_each_receivers_counter_differences_apart():
    """#351: one series over both receivers subtracts one's counter from the other's."""
    q = query("ds_flow")
    assert ("streamstats current=f last(sender_events_in) as p_in last(events_delivered) as p_out "
            "by receiver |") in q
    assert q.index(ONE_HOST) < q.index("| sort 0 _time") < q.index("| streamstats")
    # The chart still adds the receivers' differences up, as one line each way.
    assert q.endswith('| timechart span=1m sum(e1) as "Events in (Enclave 1)" '
                      'sum(e2) as "Delivered (Enclave 2)"')


def test_clock_skew_has_a_line_per_receiver():
    """A max over both would hide one receiver's negative skew behind the other's zero."""
    q = query("ds_skew")
    assert "| timechart span=1m limit=0 max(skew_ms) by receiver |" in q
    assert q.index(ONE_HOST) < q.index("by receiver")


def test_fault_history_and_stream_table_name_the_receiver():
    q = query("ds_faults")
    assert q.index(ONE_HOST) < q.index("| table _time receiver what detail")
    table = query("ds_reconcile_table")
    assert "| fields - t | head 10" in table


def test_open_gap_tile_sums_over_the_receivers():
    assert query("ds_open_gaps") == "| stats sum(open_gap_events) as open_gap_events"


def test_status_and_time_tiles_show_the_worst_receiver():
    for name, field, bad in (("ds_status", "fault_status", '"red",3,fault_status="amber",2'),
                             ("ds_time", "time", '"ALARM",2')):
        q = query(name)
        assert "rank=case(%s=%s" % (field, bad) in q, name
        assert ',%s="%s",0,true(),1)' % (field, "ok" if name == "ds_status" else "OK") in q, name
        assert q.index("| sort 0 - rank") < q.index("| head 1"), name


def test_pipeline_takes_the_worst_state_of_each_segment():
    q = query("ds_segments")
    for seg in ("e1_input", "e1_sender", "boundary", "e2_capture", "e2_receiver", "e2_siem"):
        assert "max(seg_%s) as seg_%s" % (seg, seg) in q, seg
    assert q.index('="red",3') < q.index("| stats max(") < q.index('=3,"RED"')


def test_where_and_why_lists_the_worst_receiver_first_and_names_it_only_beside_others():
    q = query("ds_where")
    assert "eventstats dc(receiver) as receivers" in q
    assert "| sort 0 - rank receiver" in q
    assert 'if(receivers>1, receiver.": "' in q
    assert q.endswith("| table where fault_detail")


def test_last_heard_is_the_quietest_receiver():
    q = query("ds_heard")
    assert "where index=wd2l sourcetype=wd2l:health by host |" in q
    assert q.index("by host") < q.index("| stats max(age_s) as age_s")


def test_audit_and_reconciliation_searches_keep_receivers_apart():
    for name, by in (("ds_audit", "by receiver, component"),
                     ("ds_reconcile", "by receiver, stream"),
                     ("ds_reconcile_table", "by stream, receiver")):
        q = query(name)
        assert q.index(ONE_HOST) < q.index(by), name


def test_reconciliation_tile_shows_the_count():
    options = load()["visualizations"]["viz_reconcile"]["options"]
    assert options["underLabel"] == "> primary | seriesByName('shown') | lastPoint()"
    assert query("ds_reconcile").endswith("| table shown state")


def test_last_check_does_not_claim_utc():
    """strftime prints the viewer's time zone, as the other tables do."""
    assert 'strftime(t,"%F %T")' in query("ds_reconcile_table")


def test_reconciliation_table_has_room_for_its_columns():
    layout = load()["layout"]
    w = {b["item"]: b["position"]["w"] for b in layout["structure"]}
    assert w["viz_reconcile_table"] == w["viz_pipeline"]


def test_no_two_panels_overlap():
    layout = load()["layout"]
    boxes = [(b["item"], b["position"]) for b in layout["structure"]]
    for i, (a, p) in enumerate(boxes):
        assert p["y"] + p["h"] <= layout["options"]["height"], a
        for b, q in boxes[i + 1:]:
            apart = (p["x"] + p["w"] <= q["x"] or q["x"] + q["w"] <= p["x"]
                     or p["y"] + p["h"] <= q["y"] or q["y"] + q["h"] <= p["y"])
            assert apart, (a, b)


def test_audit_events_are_newest_first():
    q = query("ds_audit_review")
    assert q.index("| sort 0 - _time") < q.index("| head 50")
