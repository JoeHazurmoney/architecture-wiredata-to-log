"""wd2l-receiver accept-loss: record that a stream's loss is permanent (#259).

    wd2l-receiver accept-loss --stream ID --reason TEXT [--range LO-HI]... [--operator NAME]

The command doesn't change the state file itself: the running receiver owns it. It leaves a small
request file in `requests/` beside that file. The receiver applies it within a few seconds, writes
the answer next to it, and the command prints that answer. Only the receiver's user and root can
write there, so the command needs the same rights as stopping the service. There is no socket and
no network listener."""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import hostinfo

DEFAULT_STATE = "/var/lib/wd2l/state.json"   # as receiver.env sets --state
REQUEST_DIR = "requests"
STREAM_ID = re.compile(r"[0-9a-f]{16}")
MAX_REQUEST_BYTES = 64 * 1024
MAX_REASON = 1000
MAX_OPERATOR = 100
MAX_RANGES = 100        # --range options in one request
MAX_PER_PASS = 20       # requests the receiver reads at a time, so it keeps receiving
KEEP_ANSWERS_S = 86400.0
WAIT_S = 15.0


def request_dir(state_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(state_path)), REQUEST_DIR)


def result_path(request_path: str) -> str:
    return request_path[:-len(".json")] + ".result"


def check(stream: Any, reason: Any, ranges: Any = None, operator: Any = None) -> Dict[str, Any]:
    """The request's fields, validated. Both ends use it: the receiver trusts no file. Text must
    be printable: control characters could fake log lines, and a lone surrogate can't be written
    to the audit trail."""
    if not isinstance(stream, str) or not STREAM_ID.fullmatch(stream.lower()):
        raise ValueError("the stream must be 16 hex digits")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("a reason is required")
    reason = reason.strip()
    if len(reason) > MAX_REASON or not reason.isprintable():
        raise ValueError("the reason must be printable text, at most %d characters" % MAX_REASON)
    if ranges is not None:
        if (not isinstance(ranges, list) or not 0 < len(ranges) <= MAX_RANGES
                or not all(isinstance(r, (list, tuple)) and len(r) == 2
                           and all(type(x) is int for x in r) and 1 <= r[0] <= r[1] < 2 ** 64
                           for r in ranges)):
            raise ValueError("ranges must be 1 to %d pairs LO-HI of sequence numbers, with "
                             "1 <= LO <= HI" % MAX_RANGES)
        ranges = sorted([int(a), int(b)] for a, b in ranges)
    if operator is not None and (not isinstance(operator, str) or not operator.isprintable()
                                 or not 0 < len(operator) <= MAX_OPERATOR):
        raise ValueError("the operator name must be printable text, at most %d characters"
                         % MAX_OPERATOR)
    return {"stream": stream.lower(), "reason": reason, "ranges": ranges, "operator": operator}


def _create(path: str, body: Dict[str, Any]) -> None:
    """Write a whole file at once, readable by the receiver's user when root wrote it (the
    directory keeps everyone else out)."""
    tmp = os.path.join(os.path.dirname(path), ".tmp-" + os.path.basename(path))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o644)
            json.dump(body, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------- the command's side

def write_request(state_path: str, stream: str, reason: str,
                  ranges: Optional[Sequence[Sequence[int]]] = None,
                  operator: Optional[str] = None) -> str:
    """Leave one request for the receiver. Returns its path. The directory is never made here:
    a root-owned one would leave the receiver unable to remove what it read."""
    body = check(stream, reason, None if ranges is None else [list(r) for r in ranges], operator)
    directory = request_dir(state_path)
    try:
        os.stat(directory)
    except FileNotFoundError:
        raise ValueError("no request directory %s: is a receiver of this version running with "
                         "--state %s?" % (directory, state_path))
    auid = hostinfo.loginuid()
    if auid is not None:
        body["auid"] = auid        # who logged in, kept across sudo
    path = os.path.join(directory, "%d-%s.json" % (time.time() * 1000, os.urandom(4).hex()))
    _create(path, body)
    return path


def _answer(path: str) -> Optional[Dict[str, Any]]:
    """The receiver's answer to the request at `path`, removed once read."""
    try:
        with open(result_path(path), encoding="utf-8") as f:
            res = json.load(f)
        os.unlink(result_path(path))
    except FileNotFoundError:
        return None
    return res


def _wait(path: str, seconds: float) -> Optional[Dict[str, Any]]:
    end = time.monotonic() + seconds
    while True:
        res = _answer(path)
        if res is not None or time.monotonic() >= end:
            return res
        time.sleep(0.1)


def _range(text: str) -> Tuple[int, int]:
    m = re.fullmatch(r"(\d+)-(\d+)", text)
    if not m or not 1 <= int(m.group(1)) <= int(m.group(2)):
        raise argparse.ArgumentTypeError("expected LO-HI with 1 <= LO <= HI, not %r" % text)
    return int(m.group(1)), int(m.group(2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wd2l-receiver accept-loss",
        description="Record that a stream's loss is permanent. Nothing is deleted: the gap is "
                    "counted as accepted instead of open, and the acceptance is audited. Replay "
                    "first (docs/runbooks/accept-a-loss.md).")
    p.add_argument("--stream", required=True, help="the stream id, 16 hex digits")
    p.add_argument("--reason", required=True, help="why the loss is accepted; goes in the audit "
                                                   "trail")
    p.add_argument("--range", dest="ranges", action="append", type=_range, metavar="LO-HI",
                   help="accept only these sequence numbers (repeatable; default: every open gap)")
    p.add_argument("--operator", help="your name, recorded as self-declared")
    p.add_argument("--state", default=DEFAULT_STATE,
                   help="the running receiver's --state file (default: %(default)s)")
    p.add_argument("--wait", type=float, default=WAIT_S,
                   help="seconds to wait for the receiver's answer (default: %(default)s); 0 "
                        "leaves the request and returns at once")
    return p


def _say(text: str) -> None:
    print("wd2l-receiver accept-loss: %s" % text, file=sys.stderr)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """0 accepted (or the request is left, with --wait 0), 1 refused or no answer, 2 the request
    couldn't be made."""
    try:
        a = build_parser().parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 2
    try:
        path = write_request(a.state, a.stream, a.reason, a.ranges, a.operator)
    except PermissionError as e:
        _say("%s: run it with sudo, or as the receiver's user" % e)
        return 2
    except (ValueError, OSError) as e:
        _say(str(e))
        return 2
    if a.wait <= 0:
        print("request left in %s; the receiver applies it within a few seconds of running" % path)
        return 0
    res = _wait(path, a.wait)
    if res is None:
        # Taken back, so it can't be applied by surprise when a stopped receiver starts again.
        try:
            os.unlink(path)
            withdrawn = True
        except FileNotFoundError:
            withdrawn = False
        res = _wait(path, 0.5)      # the receiver may have read it just before
        if res is None:
            _say("no answer in %g s; %s. Check that wd2l-receiver is running, and its log for "
                 "`accept-loss`" % (a.wait, "the request was withdrawn" if withdrawn
                                    else "the receiver took the request"))
            return 1
    if res.get("ok") is True:
        print(res.get("message"))
        return 0
    _say("refused: %s" % res.get("message"))
    return 1


# ---------------------------------------------------------------- the receiver's side

def prepare_dir(state_path: str) -> str:
    """The request directory, readable and writable by the receiver's user (and root) only."""
    directory = request_dir(state_path)
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    os.chmod(directory, 0o700)
    return directory


def pending(directory: str) -> List[str]:
    """The requests waiting, oldest first (their names start with the time). Answers nobody
    collected, and half-written files, are removed after a day."""
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []
    out = []
    for name in names:
        if name.endswith(".json") and not name.startswith("."):
            out.append(name)
        elif name.endswith(".result") or name.startswith(".tmp-"):
            path = os.path.join(directory, name)
            try:
                if time.time() - os.lstat(path).st_mtime > KEEP_ANSWERS_S:
                    os.unlink(path)
            except OSError:
                pass
    return out


def owner(path: str) -> Optional[int]:
    """Who made the request file: the kernel's word, unlike anything written inside it."""
    try:
        return os.lstat(path).st_uid
    except OSError:
        return None


def read_request(path: str) -> Dict[str, Any]:
    """The request at `path`, validated. Raises ValueError saying why it is refused. Only a plain
    file of the receiver's user or root is read: no link, and no pipe that would stall."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise ValueError("can't open it: %s" % ("it is a link" if e.errno == errno.ELOOP
                                                else e.strerror))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a plain file")
        if st.st_uid not in (0, os.geteuid()):
            raise ValueError("owned by uid %d: only root and the receiver's user may ask"
                             % st.st_uid)
        data = os.read(fd, MAX_REQUEST_BYTES + 1)
    except OSError as e:
        raise ValueError("can't read it: %s" % e.strerror)
    finally:
        os.close(fd)
    if len(data) > MAX_REQUEST_BYTES:
        raise ValueError("too big for a request")
    try:
        body = json.loads(data.decode("utf-8"))
    except RecursionError:
        raise ValueError("not JSON: too deeply nested")
    except ValueError as e:
        raise ValueError("not JSON: %s" % e)
    if not isinstance(body, dict):
        raise ValueError("not a JSON object")
    req = check(body.get("stream"), body.get("reason"), body.get("ranges"), body.get("operator"))
    auid = body.get("auid")
    req["auid"] = auid if type(auid) is int and 0 <= auid < hostinfo.UNSET_AUID else None
    return req


def answer(path: str, ok: bool, message: str) -> None:
    """Tell the command what happened. A failure to do so changes nothing."""
    try:
        _create(result_path(path), {"ok": ok, "message": message})
    except OSError:
        pass
