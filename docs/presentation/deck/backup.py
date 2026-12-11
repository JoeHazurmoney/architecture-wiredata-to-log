"""The divider and the 15 backup slides (B1 to B15), with their speaker notes.

Each backup slide supports one core slide and still follows the deck's rules: one idea,
a headline, at most five bullets and a visual. B11 (the glossary) supports no single slide.
B1 to B10 sit in the order of the core slide they support. B12 to B15 were added after
the glossary, so the older slide numbers did not move.
"""
from pathlib import Path

from PIL import Image
from pptx.enum.text import MSO_ANCHOR
from pptx.util import Inches, Pt

from deck import diagrams
from deck.primitives import (
    CAPTION_H_IN,
    _style_run,
    _textbox,
    add_bullets,
    add_image,
    add_slide,
    add_table,
    add_terminal,
)
from deck.theme import (
    COLORS,
    CONTENT_W_IN,
    FONT_SEMIBOLD,
    FULL_BOX,
    MARGIN_IN,
    VISUAL_BOX,
    Box,
)

IMG = Path(__file__).resolve().parent.parent / "img"
V = VISUAL_BOX
BULLET_PT = 18  # detail slides: a notch under the core slides' 20 pt
MIDDLE_DOT = "·"


def _img(name: str) -> Path:
    return IMG / name


def _new(prs, n: int, supports: int | None, headline: str, notes: str):
    """A backup slide: the act label names the slide it supports; the number reads B<n>."""
    act = "Backup" if supports is None else f"Backup {MIDDLE_DOT} supports slide {supports}"
    return add_slide(prs, headline=headline, notes=notes.strip(), act=act, number=f"B{n}")


def _table_pt(slide, pt: float) -> None:
    """Resize every run in the slide's table. The primitive's default is 14 pt."""
    table = next(s for s in slide.shapes if s.name == "visual:table").table
    for row in table.rows:
        for cell in row.cells:
            for para in cell.text_frame.paragraphs:
                for run in para.runs:
                    run.font.size = Pt(pt)


# ------------------------------------------------------------------ the divider


def divider(prs) -> None:
    notes = """
That is the end of the main talk. The slides from here are backup.
I use them only if someone asks for more detail on a step.
Each one supports one slide from the talk, and its label at the top says which.

Takeaway: The backup slides hold the detail, if you want it.
"""
    slide = add_slide(prs, headline="Backup", notes=notes.strip())
    head = next(s for s in slide.shapes if s.name == "headline")
    head.top, head.height = Inches(2.3), Inches(1.3)
    head.text_frame.paragraphs[0].runs[0].font.size = Pt(44)
    rule = next(s for s in slide.shapes if s.name == "accent-rule")
    rule.top = Inches(3.7)
    sub = _textbox(slide, Box(MARGIN_IN, 3.95, CONTENT_W_IN, 0.55), "subtitle")
    run = sub.text_frame.paragraphs[0].add_run()
    run.text = "Detail for questions"
    _style_run(run, 24, COLORS["ink"])


# ------------------------------------------------------------------ the backup slides


def b01(prs) -> None:
    notes = """
This table backs up slide 3. Each row is a design rule, and next to it is the reason.
The rules all follow from one fact: nothing can come back.
So the sender can never be told to slow down or to send again. Everything the receiver needs must be inside the packets.
And because we can't prevent every loss, we make sure each loss is seen and can be fixed.

Takeaway: Every design rule follows from the link being one-way.
"""
    slide = _new(prs, 1, 3, "The design rules, and why each one exists", notes)
    add_table(
        slide,
        ["The rule", "Why"],
        [
            ["Number every event", "A skipped number is the only way to see a loss"],
            ["Put two checks in every packet", "The receiver can't ask whether data changed"],
            ["Send a heartbeat every second", "Silence must mean a fault, not a quiet hour"],
            ["Save every packet before reading it", "A stopped receiver can catch up later"],
            ["Report, don't retransmit", "Nothing can come back to ask for a resend"],
            ["Keep a stored copy in Enclave 1", "A named gap can be filled by sending again"],
        ],
        Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 4.5),
        col_widths=[2.4, 3.4],
    )
    _table_pt(slide, 16)


def b02(prs) -> None:
    notes = """
This backs up slide 6. It lists what happens for each kind of failure.
The pattern is the same in every row. Either nothing is lost, or the loss shows up as a gap with exact numbers.
Then we fill the gap. If Enclave 2 still has the packets on disk, we replay its archive.
If the packets never arrived, we send the events again from the stored copy in Enclave 1.

Takeaway: Each failure either loses nothing or leaves a named gap that we can fill.
"""
    slide = _new(prs, 2, 6, "What happens when something breaks", notes)
    add_table(
        slide,
        ["What could fail", "Effect on logs", "How we recover"],
        [
            ["Packets lost on the link", "Those events become named gaps",
             "Send them again from Enclave 1"],
            ["The receiver stops", "Nothing lost: capture keeps saving",
             "Replay the archive in Enclave 2"],
            ["The SIEM is down", "Nothing lost: events wait on disk",
             "They drain when it returns"],
            ["The tap or fiber is down", "Events sent meanwhile are lost",
             "A gap names the range; send again"],
            ["The sender restarts", "A new stream, linked to the old one",
             "No action: no false gaps"],
        ],
        Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 4.4),
        col_widths=[2.0, 2.6, 2.6],
    )
    _table_pt(slide, 16)


def b03(prs) -> None:
    notes = """
This backs up slide 10. It is the packet layout, field by field, with the size of each one.
The header is 64 bytes and the closing check is 4 bytes. That is the 68 bytes of wrapping.
The stream and the number are each 8 bytes, so they do not run out during a run.
A heartbeat uses the same layout, with type 2.
The full layout, with a worked example in hex, is in the project's interface description.

Takeaway: The whole format is one fixed header, the event, and a closing check.
"""
    slide = _new(prs, 3, 10, "The packet, field by field", notes)
    add_table(
        slide,
        ["Offset", "Bytes", "Field", "What it holds"],
        [
            ["0", "4", "magic", "The letters WD2L"],
            ["4", "2", "version, type", "Version 1; type 1 is data, 2 is a heartbeat"],
            ["8", "8", "stream", "A random name for this sender run"],
            ["16", "8", "number", "1, 2, 3 and up, for each event"],
            ["24", "4", "piece, pieces", "Which piece this is, and how many"],
            ["28", "4", "length", "The size of the whole event"],
            ["32", "32", "SHA-256", "A fingerprint of the whole event"],
            ["64", "n, then 4", "payload, CRC-32", "The event, then a check of the packet"],
        ],
        Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 4.6),
        col_widths=[0.8, 1.0, 1.7, 4.2],
    )


def b04(prs) -> None:
    notes = """
This backs up slide 13. It shows why we save every packet first.
In this run, the lab stopped the receiver while events were still flowing. The capture kept running.
When the receiver came back, it reported one gap. Then the lab replayed the saved archive, and the gap was filled.
The final count is 5,001 sent and 5,001 received, with no duplicates.

Takeaway: A stopped receiver loses nothing, because the saved packets can be replayed.
"""
    slide = _new(prs, 4, 13, "A receiver outage is filled from the saved packets", notes)
    add_bullets(slide, [
        "The receiver was stopped mid-run",
        "Capture kept saving packets",
        "A replay of the archive filled the gap",
        "5,001 sent, 5,001 received",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "== simulating receiver outage with SIGTERM",
        "   (capture keeps running)",
        "== receiver restarted",
        "== replaying the capture archive to fill the outage",
        "reconcile:       52eb9cf72495947c cut 5001 balanced",
        "sent:            5001",
        "received:        5001",
        "duplicates:      0",
        "gaps (reported): 0",
        "(during the outage the live receiver reported 1 gap",
        " record(s); the archive replay filled them)",
    ], Box(V.left, V.top, V.width, 4.3),
        title="Software lab: lab/run-lab.sh --receiver-outage")


def b05(prs) -> None:
    notes = """
This backs up slide 15. It answers the question "is the data really unchanged?"
The lab sent three real log files through the path, line by line. That was 17,624 events.
In Enclave 2 it rebuilt the three files from the events. Then it compared a SHA-256 fingerprint of each file.
All three match. The rebuilt files are the same as the originals, byte for byte.

Takeaway: Whole log files can be rebuilt on the far side, byte for byte.
"""
    slide = _new(prs, 5, 15, "Three log files rebuilt, byte for byte", notes)
    add_bullets(slide, [
        "Three real log files, sent together",
        "17,624 events, no gaps",
        "Rebuilt in Enclave 2 from the events",
        "Every fingerprint matches",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "sent:            17624",
        "received:        17624",
        "gaps (reported): 0",
        "",
        "file        result   sha256 (first 16)",
        "messages    MATCH    b40e6d0aa8c8e1ea",
        "secure      MATCH    a1889c62064889fd",
        "audit.log   MATCH    45667f63a6712354",
        "PASS: every file rebuilt byte for byte",
    ], Box(V.left, V.top, V.width, 3.8),
        title="Software lab: lab/run-lab.sh --files messages secure audit.log")


def b06(prs) -> None:
    notes = """
This backs up slide 16. Here the lab pulled the tap for part of a run of 20,001 events.
About half arrived. The other 10,005 were reported as gaps, so the count still adds up.
The first fault record is red, at the boundary, with rule 1. That is what the lab expected for a dead link.
After the link came back, the status returned to ok.

Takeaway: A dead link is reported as red at the boundary, and it clears when the link returns.
"""
    slide = _new(prs, 6, 16, "Pull the tap: the fault is found, then it clears", notes)
    add_bullets(slide, [
        "The tap was pulled mid-run",
        "9,996 arrived; 10,005 reported missing",
        "First record: red, at the boundary",
        "Status returned to ok afterwards",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "== fault run: tap-down",
        "sent:            20001",
        "received:        9996",
        "gaps (reported): 10005",
        "fault records: [('red', 'boundary', 1), ('ok', None, 0),",
        "  ('amber', 'boundary', 9), ('ok', None, 0),",
        "  ('amber', 'e1-input', 5), ('ok', None, 0)]",
        "expected:      ('red', 'boundary', 1)",
        "PASS: fault reported where expected, then cleared",
    ], Box(V.left, V.top, V.width, 3.8),
        title="Software lab: lab/run-lab.sh --fault tap-down")


def b07(prs) -> None:
    notes = """
This backs up slide 17. It is the lower part of the same dashboard.
The top table is the fault history. It shows a real amber fault from when the lab's SIEM was starting, and then ok.
Below it are six small tables, one for each segment. Each lists the signals that segment reports.
When a box turns red on the top row, the on-call person reads that segment's table.

Takeaway: Each segment has its own detail table, so a fault leads to its cause.
"""
    slide = _new(prs, 7, 17, "Each segment has its own detail table", notes)
    add_image(slide, _img("dashboard-segments.png"), FULL_BOX,
              caption="Fault history and the six segment tables, from the lab's dashboard")


def b08(prs) -> None:
    notes = """
This backs up slide 17. Two more checks sit behind the dashboard.
First, both sides keep an audit trail. Each record carries a fingerprint of the one before, so a removed record would break the chain.
Here both chains check out. The sender's records also cross the link, and all 10 arrived.
Second, reconcile compares what was sent with what arrived. Here it balanced at 5,001.

Takeaway: An audit trail and an hourly reconcile check back up the live dashboard.
"""
    slide = _new(prs, 8, 17, "An audit trail and a reconcile check back it up", notes)
    add_bullets(slide, [
        "Both sides keep a chained audit trail",
        "The sender's records cross the link",
        "Reconcile compares sent with received",
        "No fault, no false alarm",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "audit audit-e1:  10 records, chain ok",
        "audit audit-e2:  11 records, chain ok",
        "sender audit:    10 of 10 records arrived in-band",
        "reconcile:       4bf8f77a29feb3cf cut 5001 balanced",
        "fault records:       []",
        "time_status records: []",
        "PASS: no fault and no time alarm",
    ], Box(V.left, V.top, V.width, 3.2), title="Software lab: lab/run-lab.sh (a clean run)")


def b09(prs) -> None:
    notes = """
This backs up slide 4. These are the numbers from one clean run of the software lab.
The lab sent 5,001 events and 5,001 arrived. There were no duplicates and no gaps.
The slowest packet took 17 milliseconds to cross the link.
The last tile is the one-way proof. The lab counts the frames Enclave 2 tried to send back, and the count was zero.

Takeaway: A clean run delivers every event, and nothing travels back.
"""
    slide = _new(prs, 9, 4, "A clean run, by the numbers", notes)
    diagrams.stat_tiles(slide, FULL_BOX, [
        ("5,001", "events sent"),
        ("5,001", "events received"),
        ("0", "gaps and duplicates"),
        ("17 ms", "slowest link crossing"),
        ("0", "frames sent back"),
    ])


def b10(prs) -> None:
    notes = """
This backs up slide 19. It covers size and speed.
Each packet has 68 bytes of wrapping. A normal packet then carries up to 1,404 bytes of event, and bigger events are split.
The largest event we accept is 256 kilobytes by default.
The project's notes record a lab run at 5,000 events a second with no loss. We still need to test real volume on real hardware.

Takeaway: The format is light, and production volume is the next thing to prove.
"""
    slide = _new(prs, 10, 19, "Size and speed: the format is light", notes)
    diagrams.stat_tiles(slide, FULL_BOX, [
        ("68", "bytes of wrapping per packet"),
        ("1,404", "bytes of event per packet"),
        ("256 KB", "largest event, by default"),
        ("5,000", "events a second in a lab run"),
    ])


def b11(prs) -> None:
    notes = """
This is the glossary. It lists the terms from the talk in plain words.
Use it if a term on a slide was new to you.
An enclave is a network kept apart. A stream is one run of the sender. A gap is a range of missing numbers.
The others are on the slide.

Takeaway: Every term in the talk has a plain meaning, and they are all here.
"""
    slide = _new(prs, 11, None, "Glossary", notes)
    add_table(
        slide,
        ["Term", "Plain meaning"],
        [
            ["Enclave", "A network kept apart from other networks"],
            ["Tap", "A device that copies the traffic on a cable"],
            ["Aggregator", "A server that collects logs from many hosts"],
            ["SIEM", "The tool where people search and watch logs"],
            ["Stream", "One run of the sender, with a random name"],
            ["Heartbeat", "A small packet, every second, naming the last number sent"],
            ["Gap", "A range of event numbers that did not arrive"],
            ["Replay", "Reading saved packets again to fill a gap"],
            ["Accepted loss", "A gap recorded as permanent, counted apart from new loss"],
        ],
        Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 4.6),
        col_widths=[1.2, 4.6],
    )


def b12(prs) -> None:
    notes = """
This backs up slide 8. It shows how a log from another host reaches the log server.
Each source host runs a forwarder. The forwarder sends to a log aggregator, which is Cribl in our lab.
The aggregator puts the event and its host name into the text of a syslog message.
rsyslog passes only that text to our sender. So the name of the rsyslog host never replaces the source host.
The picture uses homepc as the example.

Takeaway: The host name set at the source rides along all the way to the SIEM.
"""
    slide = _new(prs, 12, 8, "A log from another host keeps its host name", notes)
    diagrams.host_path(slide, FULL_BOX)


def b13(prs) -> None:
    notes = """
This backs up slide 8. It is a search in the lab's SIEM, run on 2026-12-10.
It asks the enclave1 index for two source hosts. homepc is a Windows PC. wd2l-recv is a Linux VM, and here it is only a source.
Each row keeps its own host name. Each also has the stream and number that our sender gave it.
The rows share one stream, because they all went through the same sender.
The log server's name, wd2l-logsrv, is nowhere in the host column.

Takeaway: The SIEM shows where each log came from, not which server relayed it.
"""
    slide = _new(prs, 13, 8, "In the SIEM, each event names its own host", notes)
    # Two strips of one screenshot, stacked: the search, then its results. Dropping the
    # toolbar rows between them lets the text show larger.
    strips = [_img("host-search.png"), _img("host-results.png")]
    heights = []
    for path in strips:
        with Image.open(path) as image:
            heights.append(FULL_BOX.width * image.height / image.width)
    gap, caption_h = 0.12, CAPTION_H_IN
    top = FULL_BOX.top + (FULL_BOX.height - sum(heights) - gap - caption_h) / 2
    add_image(slide, strips[0], Box(FULL_BOX.left, top, FULL_BOX.width, heights[0]))
    add_image(slide, strips[1],
              Box(FULL_BOX.left, top + heights[0] + gap, FULL_BOX.width, heights[1] + caption_h),
              caption="The lab SIEM's search and its results, 2026-12-10")


def b14(prs) -> None:
    notes = """
This backs up slide 17. Some gaps can never be filled, because no replay can bring them back.
The 523 on slide 17 is that kind. On 2026-12-11 we accepted it as lost.
Open gap events went from 523 to 0, and Reconciliation went from RED to OK. Our other receiver went from 120 to 0.
With two receivers, that gap tile shows only the one that reported last.
Nothing was deleted, and no restart was needed.
The streams still show as not balanced in their records. A new gap is open again, and turns the tiles red.

Takeaway: Accepting an old loss clears the way to see a new one.
"""
    slide = _new(prs, 14, 17, "Once a loss is accepted, the red tiles turn green", notes)
    # One strip of tiles above the other, each with its name on the left.
    label_w, gap = 1.6, 0.16
    strips = [("Before", _img("accept-before-tiles.png")), ("After", _img("accept-after-tiles.png"))]
    strip_h = (FULL_BOX.height - gap - CAPTION_H_IN) / len(strips)
    for i, (label, path) in enumerate(strips):
        top = FULL_BOX.top + i * (strip_h + gap)
        text = _textbox(slide, Box(FULL_BOX.left, top, label_w, strip_h), f"label-{label.lower()}")
        text.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        run = text.text_frame.paragraphs[0].add_run()
        run.text = label
        _style_run(run, 24, COLORS["navy"], FONT_SEMIBOLD)
        last = i == len(strips) - 1
        add_image(slide, path,
                  Box(FULL_BOX.left + label_w, top, FULL_BOX.width - label_w,
                      strip_h + (CAPTION_H_IN if last else 0)),
                  caption="The lab dashboard's top tiles, 2026-12-11" if last else None)


def b15(prs) -> None:
    notes = """
This backs up slide 16. When a gap can't be filled, an operator accepts the loss with one command on the receiver.
It needs the stream and a reason, and the receiver keeps running.
Each acceptance leaves an audit record: the stream, how many events, why, and who.
The operator name is only what was typed. On a container host, the actor column shows the receiver's own account.
These four records add up to the 523 on the slide before.
The gap records stay. The stream still shows as not balanced, now marked as all accepted.

Takeaway: A loss is accepted on the record, never erased.
"""
    slide = _new(prs, 15, 16, "One command accepts the loss, and leaves a record", notes)
    add_terminal(slide, [
        "$ sudo podman exec wd2l-receiver wd2l-receiver accept-loss --stream 3033f78a1782aae8 \\",
        "    --reason \"Old lab stream with a permanent gap; loss accepted by the owner on 2026-12-11\" \\",
        "    --operator Joe",
        "accepted 511 events of stream 3033f78a1782aae8 as lost",
    ], Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 1.7),
        title="Lab receiver wd2l-recv, 2026-12-11 05:36:43 UTC")
    # Two strips of one screenshot, stacked: the column names, then four of the records.
    strips = [_img("accept-record-header.png"), _img("accept-record-rows.png")]
    heights = []
    for path in strips:
        with Image.open(path) as image:
            heights.append(FULL_BOX.width * image.height / image.width)
    top = FULL_BOX.top + FULL_BOX.height - sum(heights) - CAPTION_H_IN
    add_image(slide, strips[0], Box(FULL_BOX.left, top, FULL_BOX.width, heights[0]))
    add_image(slide, strips[1],
              Box(FULL_BOX.left, top + heights[0], FULL_BOX.width, heights[1] + CAPTION_H_IN),
              caption="The audit records for the 523 events, as searched in the lab's SIEM")


def build_backup(prs) -> None:
    """Add the divider and the backup slides, in order."""
    divider(prs)
    for build in (b01, b02, b03, b04, b05, b06, b07, b08, b09, b10, b11, b12, b13, b14, b15):
        build(prs)
