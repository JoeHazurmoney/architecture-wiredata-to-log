import configparser
import glob
import os
import re

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SPLUNK = os.path.join(REPO, "deploy", "receiver", "splunk")


def conf(name):
    with open(os.path.join(SPLUNK, name)) as f:
        text = re.sub(r"\\\n", " ", f.read())
    cp = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",))
    cp.optionxform = str
    cp.read_string(text)
    return cp


def test_every_alert_the_docs_name_exists():
    names = set(conf("savedsearches.conf").sections())
    named = set()
    for path in glob.glob(os.path.join(REPO, "docs", "**", "*.md"), recursive=True):
        with open(path, encoding="utf-8") as f:
            named |= set(re.findall(r'"(WD2L - [^"]+)"', f.read()))
    assert named and not named - names, sorted(named - names)


def test_new_alerts_and_review_report():
    s = conf("savedsearches.conf")
    for name in ("WD2L - Fault segment", "WD2L - Reconciliation not balanced",
                 "WD2L - Audit trail", "WD2L - Time quality"):
        assert "index=wd2l " in s[name]["search"] and "wd2l_audit" not in s[name]["search"]
    assert "index=wd2l_audit" in s["WD2L - Audit review (daily)"]["search"]


def test_reconciliation_alert_fires_only_without_open_gaps():
    """Final review I3: a stream with a permanent gap never balances again; open gaps are the
    "Events lost" alert's job, so this one fires only for the unexplained case."""
    search = conf("savedsearches.conf")["WD2L - Reconciliation not balanced"]["search"]
    assert "latest(gaps_open) as gaps_open" in search
    # Gaps dropped past the receiver's cap explain it too (#129); older records lack the field.
    assert "latest(gaps_forgotten) as gaps_forgotten" in search
    # An accepted loss (#259) leaves no open gap and never balances: it must not fire either.
    assert "latest(all_gaps_accepted) as all_accepted" in search
    assert re.search(r"\| where balanced_checks=0 AND gaps_open=0 AND coalesce\(gaps_forgotten, 0\)=0"
                     r' AND coalesce\(all_accepted, "false"\)!="true"\s*$', search), search


def test_silent_alert_names_each_silent_receiver():
    """#352: a count over all receivers fires only when every one of them is silent."""
    alert = conf("savedsearches.conf")["WD2L - Receiver silent"]
    q = " ".join(alert["search"].split())
    assert q.startswith("| tstats latest(_time) as last where index=wd2l sourcetype=wd2l:health "
                        "earliest=-24h latest=now by host |")
    assert "| where isnull(last) OR now()-last>900 |" in q
    assert "| rename host as receiver | table receiver last_heard silent_minutes" in q
    assert "round((now()-last)/60)" in q
    assert "24 hours" in alert["description"]
    assert alert["alert_comparator"] == "greater than" and alert["alert_threshold"] == "0"


def test_silent_alert_still_fires_when_no_receiver_is_heard_at_all():
    """With no record in 24 hours there is no host to list; one row must still come out. It has
    to be added before the filter, or it would also fire while every receiver is fine."""
    q = " ".join(conf("savedsearches.conf")["WD2L - Receiver silent"]["search"].split())
    assert "| appendpipe [stats count | where count=0 | eval host=" in q
    assert q.index("| appendpipe") < q.index("| where isnull(last)")


def test_daily_review_lists_accepted_losses():
    search = conf("savedsearches.conf")["WD2L - Audit review (daily)"]["search"]
    assert "loss_accepted" in search.split("| table", 1)[0]
    assert {"stream", "count", "operator_self_declared"} <= set(search.split("| table", 1)[1].split())


def test_daily_review_prints_ranges_as_text():
    """#347: `ranges` is a nested list, which a table shows as blank."""
    search = conf("savedsearches.conf")["WD2L - Audit review (daily)"]["search"]
    before, columns = search.split("| table", 1)
    assert '| eval ranges=json_extract(_raw, "ranges")' in before
    assert "ranges" in columns.split()


def test_tap_alert_watches_every_boundary_counter():
    """Final review follow-up: the alert covers what the receiver audits as boundary_anomaly."""
    from wd2l.receiver import BOUNDARY_COUNTERS
    search = conf("savedsearches.conf")["WD2L - Unexpected traffic or damage on the tap"]["search"]
    for name in ("other_packets", "bad_frames", "bad_events", "digest_mismatch", "records_bad"):
        assert name in BOUNDARY_COUNTERS
        assert "range(%s)" % name in search and "%s>0" % name in search, name


def test_daily_review_shows_the_sourcetype():
    """Final review I6: the reviewer can see which records came in-band from Enclave 1."""
    search = conf("savedsearches.conf")["WD2L - Audit review (daily)"]["search"]
    assert "sourcetype" in search.split("| table", 1)[1].split()


def test_audit_index_token_and_role():
    idx = conf("indexes.conf")
    assert idx["wd2l_audit"]["frozenTimePeriodInSecs"] == "31622400"
    inp = conf("inputs.conf")
    assert "wd2l_audit" not in inp["http://wd2l"]["indexes"]
    assert inp["http://wd2l_audit"]["indexes"] == "wd2l_audit"
    auth = conf("authorize.conf")
    assert "wd2l_audit" in auth["role_wd2l_auditor"]["srchIndexesAllowed"]
    for role in ("role_user", "role_power"):
        allowed = auth[role]["srchIndexesAllowed"]
        assert "wd2l_audit" not in allowed and "*" not in allowed


def test_json_parsing_for_every_wd2l_sourcetype():
    props = conf("props.conf")
    for st in ("wd2l:health", "wd2l:audit", "wd2l:sender:audit", "wd2l:sender:health"):
        assert props[st]["KV_MODE"] == "json"


def test_events_lost_counts_each_gap_once():
    """A health record's host can hold the same name twice. `stats ... by host` then counts
    the record once for each copy, which doubled lost_events on real hosts."""
    search = conf("savedsearches.conf")["WD2L - Events lost in transfer"]["search"]
    assert search.index("host=mvindex(host, 0)") < search.index("| stats sum(count) as lost_events")
