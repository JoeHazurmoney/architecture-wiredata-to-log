"""`wd2l-receiver accept-loss` (#259): an operator records that a stream's gap is permanent. The
gap is then counted apart, the stream retires, and nothing is deleted or hidden."""
import json
import os
import shlex
import stat
import threading
import time

import pytest

from wd2l import accept, audit as auditlog
from wd2l import hostinfo, receiver, wire
from wd2l.receiver import Receiver
from wd2l.sender import Sender

from helpers import FakeSock, MemOutput, eth, no_user_names, read_audit, write_pcap

WHY = "re-sent from Enclave 1, ticket 42"


def run(n=20, drop=(5,)):
    """A finished sender run, and the datagrams that arrive when `drop` (seqs) are lost."""
    s = Sender(("10.255.255.2", 5514), sock=FakeSock(), rate_pps=0)
    for i in range(n):
        s.send_event({"_raw": "event %d" % i})
    s.send_heartbeat(final=True)
    sent = s.sock.sent
    data, hb = sent[:-1], sent[-1:]
    return s, data, [d for i, d in enumerate(data, 1) if i not in drop] + hb


def make(tmp_path, out=None, **kw):
    """A live receiver with a state file and an audit trail, as deployed."""
    a = auditlog.AuditLog(str(tmp_path / "audit"), "receiver", 2, host="rx", actor="me", build="b")
    out = out or MemOutput()
    for k, v in dict(health_interval=1e9, gap_window=1, stream_retention=1000,
                     state_path=str(tmp_path / "state.json")).items():
        kw.setdefault(k, v)
    r = Receiver(out, dst_ip="10.255.255.2", dst_port=5514, audit=a, **kw)
    return r, out, a


def feed(r, dgs, now):
    for d in dgs:
        r.handle_frame(eth(d), now)


def lossy(tmp_path, drop=(5,), **kw):
    """A receiver that has one finished stream with `drop` missing, declared as gaps."""
    s, data, arrived = run(drop=drop)
    r, out, a = make(tmp_path, **kw)
    feed(r, arrived, 0)
    r.tick(3)
    return r, out, a, s, data, "%016x" % s.stream_id


def ask(tmp_path, stream, reason=WHY, **kw):
    return accept.write_request(str(tmp_path / "state.json"), stream, reason, **kw)


def result(path):
    with open(accept.result_path(path)) as f:
        return json.load(f)


def events(a, name):
    return [x for x in read_audit(a.dir) if x["event"] == name]


def request_files(tmp_path):
    return sorted(os.listdir(str(tmp_path / "requests")))


# ---------------------------------------------------------------- accepting

def test_accepting_counts_the_gap_apart_and_the_evidence_stays(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path, drop=(5, 6, 9))
    assert r.emit_health(3)["open_gap_events"] == 3
    path = ask(tmp_path, sid)
    r.tick(4)
    assert result(path)["ok"] is True and "3 events" in result(path)["message"]
    assert request_files(tmp_path) == [os.path.basename(accept.result_path(path))]
    h = r.emit_health(4)
    assert (h["open_gap_events"], h["accepted_gap_events"]) == (0, 3)
    assert (h["reconcile_unbalanced"], h["reconcile_accepted"]) == (0, 1)
    assert h["streams"][sid]["accepted_gap_events"] == 3
    rec = out.kinds("reconcile")[-1]
    assert (rec["balanced"], rec["gaps_open"], rec["gaps_accepted"], rec["all_gaps_accepted"]) \
        == (False, 0, 3, True)
    [rc] = [x for x in events(a, "reconcile") if x["gaps_accepted"]][-1:]
    assert rc["outcome"] == "failure" and rc["all_gaps_accepted"] is True


def test_the_acceptance_is_audited_with_who_what_and_why(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path, drop=(5, 6, 9))
    ask(tmp_path, sid, operator="Joe")
    r.tick(4)
    [x] = events(a, "loss_accepted")
    assert x["outcome"] == "success" and x["stream"] == sid and x["reason"] == WHY
    assert x["ranges"] == [[5, 6], [9, 9]] and x["count"] == 3
    # The request file's owner, which the kernel vouches for; the typed name is only a claim.
    assert x["actor"] == hostinfo.id_label("uid", os.getuid())
    assert x["operator_self_declared"] == "Joe"
    assert [h["count"] for h in out.kinds("loss_accepted")] == [3]      # operators see it too
    assert [y["event"] for y in out.audits if y["event"] == "loss_accepted"] == ["loss_accepted"]


def test_users_with_no_name_are_audited_by_number(tmp_path, monkeypatch):
    """#353: what a container writes when it can't read the host's user list."""
    r, out, a, s, _, sid = lossy(tmp_path)
    no_user_names(monkeypatch)
    raw_request(tmp_path, {"stream": sid, "reason": WHY, "auid": 1001})
    r.tick(4)
    [x] = events(a, "loss_accepted")
    assert x["outcome"] == "success"
    assert (x["actor"], x["login_auid_reported"]) == ("uid=%d" % os.getuid(), "auid=1001")


def test_it_survives_a_restart_and_a_rollback_still_sees_the_gap(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path)
    ask(tmp_path, sid)
    r.tick(4)
    with open(str(tmp_path / "state.json")) as f:
        saved = json.load(f)["streams"][sid]
    # "gaps" keeps every missing number, so an older release reads them as open, never delivered.
    assert saved["gaps"] == [[5, 5]] and saved["accepted"] == [[5, 5]]
    a.close()
    r2, out2, a2 = make(tmp_path)
    h = r2.emit_health(5)
    assert (h["open_gap_events"], h["accepted_gap_events"]) == (0, 1)
    assert out2.kinds("gap") == [] and r2.streams[s.stream_id].gaps.r == []
    assert [x["stream"] for x in events(a2, "loss_accepted")] == [sid]      # once, not again


def test_an_accepted_stream_retires_after_the_retention(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path, stream_retention=100)
    r.tick(150)
    assert s.stream_id in r.streams                 # an open gap keeps it
    ask(tmp_path, sid)
    r.tick(152)
    assert s.stream_id not in r.streams and s.stream_id in r.retired
    assert out.kinds("reconcile")[-1]["all_gaps_accepted"] is True      # written before it left


def test_a_range_accepts_only_that_part(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path, drop=(5, 6, 7, 8, 12), stream_retention=100)
    ask(tmp_path, sid, ranges=[(6, 7)])
    r.tick(4)
    t = r.streams[s.stream_id]
    assert t.gaps.r == [[5, 5], [8, 8], [12, 12]] and t.accepted.r == [[6, 7]]
    [x] = events(a, "loss_accepted")
    assert x["ranges"] == [[6, 7]] and x["count"] == 2
    assert out.kinds("reconcile")[-1]["all_gaps_accepted"] is False
    r.tick(500)
    assert s.stream_id in r.streams                 # open gaps still keep it


def test_a_later_gap_on_the_same_stream_is_still_open(tmp_path):
    r, out, a = make(tmp_path)
    s = Sender(("10.255.255.2", 5514), sock=FakeSock(), rate_pps=0)
    for i in range(10):
        s.send_event({"_raw": "event %d" % i})
    s.send_heartbeat()
    feed(r, s.sock.sent[:2] + s.sock.sent[3:], 0)               # seq 3 lost
    r.tick(3)
    ask(tmp_path, "%016x" % s.stream_id)
    r.tick(4)
    assert out.kinds("reconcile")[-1]["all_gaps_accepted"] is True
    sent = len(s.sock.sent)
    for i in range(10):
        s.send_event({"_raw": "more %d" % i})
    s.send_heartbeat()
    more = s.sock.sent[sent:]
    feed(r, more[:4] + more[5:], 5)                             # seq 15 lost
    r.tick(8)
    h = r.emit_health(8)
    assert (h["open_gap_events"], h["accepted_gap_events"]) == (1, 1)
    rec = out.kinds("reconcile")[-1]                            # written at once, not in an hour
    assert (rec["balanced"], rec["gaps_open"], rec["all_gaps_accepted"]) == (False, 1, False)


def test_a_replay_that_fills_an_accepted_gap_delivers_it(tmp_path):
    r, out, a, s, data, sid = lossy(tmp_path, drop=(5, 6))
    ask(tmp_path, sid)
    r.tick(4)
    feed(r, data[4:5], 5)
    r.tick(7)
    h = r.emit_health(7)
    assert (h["open_gap_events"], h["accepted_gap_events"], h["late_fills"]) == (0, 1, 1)
    assert r.streams[s.stream_id].delivered == 19 and out.seqs().count(5) == 1
    assert out.kinds("reconcile")[-1]["all_gaps_accepted"] is True      # seq 6 is still gone
    feed(r, data[4:6], 8)
    r.tick(10)
    assert r.counters["duplicates"] == 1 and r.streams[s.stream_id].delivered == 20
    rec = out.kinds("reconcile")[-1]
    assert (rec["balanced"], rec["gaps_accepted"], rec["all_gaps_accepted"]) == (True, 0, False)
    r.audit_periodic()
    assert [x["was_accepted"] for x in events(a, "gap_filled")] == [True]


def test_a_very_long_list_of_ranges_is_split_over_records(tmp_path, monkeypatch):
    """The audit log reads its last record from the end of a file, so a record stays small."""
    monkeypatch.setattr(receiver, "MAX_AUDIT_RANGES", 2)
    r, out, a, s, _, sid = lossy(tmp_path, drop=(3, 6, 9, 12, 15))
    ask(tmp_path, sid)
    r.tick(4)
    got = events(a, "loss_accepted")
    assert [x["ranges"] for x in got] == [[[3, 3], [6, 6]], [[9, 9], [12, 12]], [[15, 15]]]
    assert [(x["part"], x["parts"], x["count"]) for x in got] == [(1, 3, 2), (2, 3, 2), (3, 3, 1)]
    assert r.emit_health(4)["accepted_gap_events"] == 5


# ---------------------------------------------------------------- never hidden

def forged(tmp_path, drop=()):
    """A finished stream whose event 3 was changed on the way: it can't balance."""
    s, data, arrived = run(drop=drop)
    arrived[2:3] = wire.encode_event(s.stream_id, 3, json.dumps({"_raw": "forged"}).encode())
    r, out, a = make(tmp_path, stream_retention=100)
    feed(r, arrived, 0)
    r.tick(3)
    return r, out, a, s, "%016x" % s.stream_id


def test_a_stream_that_does_not_balance_and_has_no_gap_is_never_hidden(tmp_path):
    r, out, a, s, sid = forged(tmp_path)
    path = ask(tmp_path, sid)
    r.tick(4)
    assert result(path)["ok"] is False and "no open gap" in result(path)["message"]
    for now in (200, 5000):                       # long past the retention: kept, and reported
        r.tick(now)
    assert s.stream_id in r.streams
    h = r.emit_health(5000)
    assert (h["reconcile_unbalanced"], h["reconcile_accepted"]) == (1, 0)
    rec = out.kinds("reconcile")[-1]
    assert (rec["balanced"], rec["all_gaps_accepted"]) == (False, False)


def test_a_gap_above_the_compared_cut_does_not_explain_a_mismatch(tmp_path):
    r, out, a = make(tmp_path)
    s = Sender(("10.255.255.2", 5514), sock=FakeSock(), rate_pps=0)
    for i in range(5):
        s.send_event({"_raw": "event %d" % i})
    s.send_heartbeat()                                          # the cut: 5
    for i in range(5):
        s.send_event({"_raw": "more %d" % i})
    data = s.sock.sent[:5] + s.sock.sent[6:]
    data[2:3] = wire.encode_event(s.stream_id, 3, json.dumps({"_raw": "forged"}).encode())
    data[5:5] = s.sock.sent[5:6]                                # the heartbeat, after event 5
    del data[8]                                                 # seq 8 lost, above the cut
    feed(r, data, 0)
    r.tick(3)
    ask(tmp_path, "%016x" % s.stream_id)
    r.tick(4)
    rec = out.kinds("reconcile")[-1]
    assert (rec["cut"], rec["balanced"], rec["gaps_open"], rec["gaps_accepted"],
            rec["all_gaps_accepted"]) == (5, False, 0, 1, False)


def test_gaps_dropped_past_the_cap_are_accepted_only_with_every_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(receiver, "MAX_GAP_RANGES", 2)
    r, out, a, s, _, sid = lossy(tmp_path, drop=(3, 6, 9))       # seq 3 is no longer tracked
    ask(tmp_path, sid, ranges=[(6, 9)])
    r.tick(4)
    assert out.kinds("reconcile")[-1]["all_gaps_accepted"] is False
    ask(tmp_path, sid)
    r.tick(6)                                       # nothing open: only the forgotten one is left
    rec = out.kinds("reconcile")[-1]
    assert (rec["gaps_forgotten"], rec["gaps_accepted"], rec["all_gaps_accepted"]) == (1, 3, True)


# ---------------------------------------------------------------- bad requests

def raw_request(tmp_path, body, name="x.json"):
    path = str(tmp_path / "requests" / name)
    with open(path, "wb") as f:
        f.write(body if isinstance(body, bytes) else json.dumps(body).encode())
    return path


def bad_bodies(sid):
    ok = {"stream": sid, "reason": WHY}
    return {
        "unknown stream": dict(ok, stream="00000000000000aa"),
        "no open gap": dict(ok, ranges=[[100, 200]]),
        "stream": dict(ok, stream="nonsense"),
        "reason": dict(ok, reason="   "),
        "ranges": dict(ok, ranges=[[9, 5]]),
        "range": dict(ok, ranges=[[5, True]]),
        "operator": dict(ok, operator=["x"]),
        "printable": dict(ok, reason="a\udc80b"),     # would break the audit record's UTF-8
        "JSON object": [1, 2],
        "not JSON": b"{nope",
        "too deeply": b"[" * 60000,
        "too big": dict(ok, reason="x" * 70000),
    }


def test_a_bad_request_is_refused_audited_and_removed(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path)
    now = 4
    for why, body in bad_bodies(sid).items():
        raw_request(tmp_path, body)
        r.tick(now)
        now += 2
        refused = events(a, "loss_accepted")[-1]
        assert refused["outcome"] == "failure" and refused["actor"].startswith("uid="), why
        res = result(str(tmp_path / "requests" / "x.json"))
        assert res["ok"] is False and why in res["message"], (why, res)
        assert request_files(tmp_path) == ["x.result"], why
    assert r.streams[s.stream_id].gaps.r == [[5, 5]]
    assert len(events(a, "loss_accepted")) == len(bad_bodies(sid))


def test_links_pipes_and_other_users_files_are_refused(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path)
    secret = tmp_path / "elsewhere.json"
    secret.write_text(json.dumps({"stream": sid, "reason": WHY}))
    os.symlink(str(secret), str(tmp_path / "requests" / "link.json"))
    os.mkfifo(str(tmp_path / "requests" / "pipe.json"))
    os.mkdir(str(tmp_path / "requests" / "dir.json"))
    r.tick(4)                                       # a pipe must not stall the receive loop
    assert [x["outcome"] for x in events(a, "loss_accepted")] == ["failure"] * 3
    r.tick(6)
    assert len(events(a, "loss_accepted")) == 3     # what can't be removed isn't read again
    assert r.streams[s.stream_id].gaps.r == [[5, 5]]


def test_a_request_from_another_user_is_refused(tmp_path, monkeypatch):
    r, out, a, s, _, sid = lossy(tmp_path)
    path = ask(tmp_path, sid)
    if os.getuid() == 0:
        other = 12345
        os.chown(path, other, other)        # only root can give a file away
    else:
        # The same case from the other side: the file is ours, and the receiver is someone else.
        other = os.getuid()
        monkeypatch.setattr(accept.os, "geteuid", lambda: other + 1)
    r.tick(4)
    [x] = events(a, "loss_accepted")
    assert x["outcome"] == "failure" and x["actor"] == hostinfo.id_label("uid", other)
    assert "only root and the receiver's user may ask" in x["error"]
    assert r.streams[s.stream_id].gaps.r == [[5, 5]]


def test_a_surprise_while_applying_never_stops_the_receiver(tmp_path, monkeypatch):
    r, out, a, s, _, sid = lossy(tmp_path)
    monkeypatch.setattr(Receiver, "_accept_loss", lambda *a: 1 / 0)
    path = ask(tmp_path, sid)
    r.tick(4)
    assert result(path)["ok"] is False
    assert events(a, "loss_accepted")[-1]["outcome"] == "failure"


def test_only_the_receivers_user_can_write_requests(tmp_path):
    r, out, a = make(tmp_path)
    assert stat.S_IMODE(os.stat(str(tmp_path / "requests")).st_mode) == 0o700
    os.chmod(str(tmp_path / "requests"), 0o777)
    a.close()
    make(tmp_path)                                  # tightened again at the next start
    assert stat.S_IMODE(os.stat(str(tmp_path / "requests")).st_mode) == 0o700


def test_a_replay_leaves_requests_for_the_live_receiver(tmp_path):
    r, out, a, s, data, sid = lossy(tmp_path)
    r.save_state()
    a.close()
    path = ask(tmp_path, sid)
    write_pcap(str(tmp_path / "cap.pcap"), data[:1])
    assert receiver.main(["--pcap", str(tmp_path / "cap.pcap"), "--state",
                          str(tmp_path / "state.json"), "--out-dir", str(tmp_path / "out"),
                          "--chronyc", "/bin/false"]) == 0
    assert os.path.exists(path)


# ---------------------------------------------------------------- state files

def test_a_state_file_from_before_acceptance_loads(tmp_path):
    r, out, a, s, _, sid = lossy(tmp_path)
    r.save_state()
    a.close()
    with open(str(tmp_path / "state.json")) as f:
        state = json.load(f)
    assert "accepted" not in state["streams"][sid]          # nothing new until it is used
    assert "accepted_forgotten" not in state["streams"][sid]
    r2, _, _ = make(tmp_path)
    t = r2.streams[s.stream_id]
    assert t.gaps.r == [[5, 5]] and t.accepted.r == [] and t.accepted_forgotten == 0


# ---------------------------------------------------------------- the command

def command(tmp_path, *args):
    return receiver.main(["accept-loss", "--state", str(tmp_path / "state.json")] + list(args))


def ticking(r):
    """The receive loop's housekeeping, in a thread, while the command waits."""
    stop = threading.Event()

    def loop():
        now = 10
        while not stop.wait(0.02):
            now += 1
            r.tick(now)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return lambda: (stop.set(), t.join(5))


def test_the_command_waits_and_says_what_happened(tmp_path, capsys):
    r, out, a, s, _, sid = lossy(tmp_path, drop=(5, 6))
    done = ticking(r)
    try:
        assert command(tmp_path, "--stream", sid.upper(), "--reason", WHY, "--range", "5-5",
                       "--operator", "Joe", "--wait", "20") == 0
        assert "accepted 1 events" in capsys.readouterr().out
        assert command(tmp_path, "--stream", sid, "--reason", WHY, "--range", "50-60",
                       "--wait", "20") == 1
        assert "refused" in capsys.readouterr().err
    finally:
        done()
    assert r.streams[s.stream_id].gaps.r == [[6, 6]]
    assert request_files(tmp_path) == []                # the command took its results away


def test_the_command_withdraws_a_request_nothing_picks_up(tmp_path, capsys):
    make(tmp_path)
    assert command(tmp_path, "--stream", "00000000000000aa", "--reason", WHY,
                   "--wait", "0.2") == 1
    assert "withdrawn" in capsys.readouterr().err
    assert request_files(tmp_path) == []


def test_without_a_wait_the_request_stays(tmp_path):
    make(tmp_path)
    assert command(tmp_path, "--stream", "00000000000000aa", "--reason", WHY, "--wait", "0") == 0
    [name] = request_files(tmp_path)
    path = str(tmp_path / "requests" / name)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644     # the receiver can read root's file
    with open(path) as f:
        assert json.load(f)["reason"] == WHY


@pytest.mark.parametrize("args", [
    ["--stream", "00000000000000aa", "--reason", ""],
    ["--stream", "00000000000000aa", "--reason", "   "],
    ["--stream", "00000000000000aa"],
    ["--reason", WHY],
    ["--stream", "xyz", "--reason", WHY],
    ["--stream", "00000000000000aa", "--reason", WHY, "--range", "9-5"],
    ["--stream", "00000000000000aa", "--reason", WHY, "--range", "5"],
    ["--stream", "00000000000000aa", "--reason", WHY, "--range", "0-5"],
    ["--stream", "00000000000000aa", "--reason", "two\nlines"],
])
def test_the_command_refuses_what_it_cannot_send(tmp_path, args):
    make(tmp_path)
    assert command(tmp_path, *args) == 2
    assert request_files(tmp_path) == []


def test_the_command_needs_a_receiver_that_takes_requests(tmp_path, capsys):
    assert command(tmp_path, "--stream", "00000000000000aa", "--reason", WHY) == 2
    assert "no request directory" in capsys.readouterr().err
    assert not (tmp_path / "requests").exists()         # never made with the wrong owner


def test_the_command_runs_as_installed(tmp_path):
    """Its default state file is the deployed one, so `podman exec` needs no options."""
    a = accept.build_parser().parse_args(["--stream", "0" * 16, "--reason", "x"])
    from test_deploy import RECEIVER_ARGS
    assert a.state == RECEIVER_ARGS[RECEIVER_ARGS.index("--state") + 1]


def documented_commands():
    """Every full accept-loss command line in the docs, as (page, arguments)."""
    docs = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
    fill = {"<16-hex id>": "0" * 16, "<stream>": "0" * 16, "<id>": "0" * 16, "<your name>": "Joe"}
    for page in ("runbooks/accept-a-loss.md", "operations/operations.md",
                 "deployment/containers.md"):
        with open(os.path.join(docs, page), encoding="utf-8") as f:
            text = f.read().replace("\\\n", " ")
        for line in text.splitlines():
            if line.startswith("sudo ") and " accept-loss " in line:
                for hole, value in fill.items():
                    line = line.replace(hole, value)
                words = shlex.split(line, comments=True)
                yield page, words[words.index("accept-loss") + 1:]


def test_the_documented_commands_parse():
    seen = set()
    for page, args in documented_commands():
        a = accept.build_parser().parse_args(args)
        accept.check(a.stream, a.reason, a.ranges and [list(r) for r in a.ranges], a.operator)
        seen.add(page)
    assert len(seen) == 3
