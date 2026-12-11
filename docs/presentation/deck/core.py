"""The 20 core slides, with their speaker notes (Joe's voice track).

Each slide function takes the presentation and adds one slide. The notes are written for
a 1-year engineer: short sentences, jargon spelled out. Every terminal card quotes real
output from the lab; nothing is made up. The sources are listed in the README.
"""
from pathlib import Path

from pptx.util import Inches, Pt

from deck import diagrams
from deck.primitives import (
    JOURNEY_STEPS,
    _style_run,
    _textbox,
    add_bullets,
    add_callout,
    add_image,
    add_journey_bar,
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

ACT_WHY = "Why"
ACT_HOW = "How it works"
ACT_FOLLOW = "Follow one event"
ACT_MATTERS = "Why it matters"

V = VISUAL_BOX
BULLET_PT = 20  # one bullet size across the core slides


def _img(name: str) -> Path:
    return IMG / name


def _new(prs, n: int, headline: str, notes: str, act: str | None, stop: int | None = None):
    """A slide with its skeleton, notes and (for slides 8 to 15) the journey bar."""
    slide = add_slide(prs, headline=headline, notes=notes.strip(), act=act, number=str(n))
    if stop is not None:
        add_journey_bar(slide, stop)
    return slide


# ------------------------------------------------------------------ Act 1: Why


def slide_01(prs) -> None:
    notes = """
Thanks for making time. I want to show you something we built, and why I think it is worth building for real.

It is called wd2l, short for wire data to log. It moves logs between two separate networks, and it only moves them one way.
On the left is Enclave 1, where the logs start. An enclave is just a network kept apart from others.
On the right is Enclave 2, where people search and watch those logs. In the middle is a link that carries data one way only.

Here is the one sentence to remember. Every log event is delivered intact, or it is reported lost by its number.
Everything you will see ran for real in our lab. In about 25 minutes I will cover the problem, the idea, one real event, and the plan.

Takeaway: Logs cross one way, and every one is accounted for.
"""
    slide = _new(prs, 1, "One way out: every log delivered, or reported lost by number", notes,
                 act=None)
    # Make the headline a large title and move the rule below it.
    head = next(s for s in slide.shapes if s.name == "headline")
    head.top, head.height = Inches(0.7), Inches(1.7)
    head.text_frame.paragraphs[0].runs[0].font.size = Pt(40)
    rule = next(s for s in slide.shapes if s.name == "accent-rule")
    rule.top = Inches(2.5)

    sub = _textbox(slide, Box(MARGIN_IN, 2.7, CONTENT_W_IN, 0.55), "subtitle")
    run = sub.text_frame.paragraphs[0].add_run()
    run.text = "wd2l (wire data to log): a working proof of concept"
    _style_run(run, 24, COLORS["ink"])
    who = _textbox(slide, Box(MARGIN_IN, 3.25, CONTENT_W_IN, 0.4), "presenter")
    run = who.text_frame.paragraphs[0].add_run()
    run.text = "Joe"
    _style_run(run, 18, COLORS["muted"], FONT_SEMIBOLD)

    diagrams.whole_path(slide, Box(MARGIN_IN, 3.8, CONTENT_W_IN, 3.05))


def slide_02(prs) -> None:
    notes = """
Let's start with the problem. Some networks are allowed to send data out, but never to take data in.
That rule protects them. It also breaks almost every log tool we know.

Look at the top row. A normal log tool sends some logs, then waits for the other side to say "got it".
That answer is called an acknowledgement. If no answer comes, the tool sends the logs again.

Now look at the bottom row. On a one-way link, the answer can never come back.
So the usual fix is plain syslog over UDP, which sends and hopes.
If a packet is dropped on the way, nobody is told. A missing log could look the same as a quiet day.
And a missing log could be the one that mattered.

Takeaway: Without an answer coming back, plain one-way logging could lose logs and never know.
"""
    slide = _new(prs, 2, "Log tools expect an answer. A one-way link never gives one.", notes,
                 ACT_WHY)
    add_bullets(slide, [
        "Some networks may send, never receive",
        "Log tools wait for a \"got it\"",
        "No answer means no proof of delivery",
        "Plain one-way syslog could lose logs silently",
        "A missing log could hide a real problem",
    ], size=BULLET_PT)
    diagrams.ack_vs_oneway(slide, V)


def slide_03(prs) -> None:
    notes = """
So here is the idea. We can't get an answer back. We accept that, and we make the data prove itself.

Before an event leaves, the sender gives it a number. One, two, three, and so on.
Each packet also carries two checks, so the far side can tell if anything changed on the way.
The far side saves a copy of everything it hears. Then it looks at the numbers.
If a number is skipped, it says so, and it names the number.

Look at the picture. Every event ends one of two ways. It is delivered intact, or it is reported lost by number.
The third box is the one we remove. An event is never silently missing.
And because the loss has a number, we can send that exact event again from a stored copy.

Takeaway: We can't stop every loss, but we can make every loss visible and fixable.
"""
    slide = _new(prs, 3, "Send one way, and account for every single event", notes, ACT_WHY)
    add_bullets(slide, [
        "Number every event before it leaves",
        "Make every packet check itself",
        "Keep a copy of everything captured",
        "Report any missing number, by number",
        "Send it again from a stored copy",
    ], size=BULLET_PT)
    diagrams.two_outcomes(slide, V)


def slide_04(prs) -> None:
    notes = """
Before the details, let me be clear about what is proven and what is not.

The left column is our software lab. It builds both enclaves and the link on one machine.
We sent 5,001 events through it, and 5,001 arrived. We also dropped packets on purpose, stopped the receiver, and pulled the tap.
Each time, every event was delivered or named. And Enclave 2 sent zero frames back.

The middle column is our lab hosts. Two hardened virtual machines and one small board run the real thing.
A real log server feeds the sender, and a real SIEM receives the events. A SIEM is the tool where people search logs.

The right column is what we have not done. We have not used a real tap or real fiber. The lab copies the traffic with a virtual switch.
We have not run at production volume. That is the work I am asking for.

Takeaway: The design works end to end in the lab, and real hardware is the next step.
"""
    slide = _new(prs, 4, "It works today in the lab; real hardware comes next", notes, ACT_WHY)
    diagrams.columns(slide, FULL_BOX, [
        ("Proven: the software lab", "e1", [
            "The whole path on one machine",
            "5,001 of 5,001 events arrived",
            "Loss, outages and faults injected",
            "Enclave 2 sent 0 frames back",
        ]),
        ("Proven: the lab hosts", "e2", [
            "Two hardened virtual machines, one small board",
            "A real log server in, a real SIEM out",
            "Installed from signed packages",
            "One real event followed end to end",
        ]),
        ("Next: real hardware", "link", [
            "A real network tap and fiber",
            "Production log volume",
            "A one-year retention server",
            "Site alerts and practice drills",
        ]),
    ])


# ------------------------------------------------------------------ Act 2: How it works


def slide_05(prs) -> None:
    notes = """
Here is the whole design on one slide.

On the left, in Enclave 1, hosts send their logs to an aggregator. An aggregator is a server that collects logs from many hosts.
It hands each event to our sender. The sender is a small program that we wrote.

In the middle is the link. A network tap is a device that copies the traffic on a cable.
The copy leaves on a single strand of fiber. Fiber normally comes in pairs, one strand for each direction.
We connect only one. So there is no physical path for anything to come back. That is the red line.

On the right, in Enclave 2, a capture step saves every packet to disk.
Our receiver rebuilds the events and checks them. Then it gives them to the SIEM.
Two small programs and one cable. That is the whole product.

Takeaway: The one-way rule is enforced by the hardware, not by a setting someone could change.
"""
    slide = _new(prs, 5, "Two enclaves, one tap, one strand of fiber", notes, ACT_HOW)
    diagrams.whole_path(slide, Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 3.6),
                        detail=True)
    add_callout(slide, "Only one fiber strand is connected. Nothing can carry data back.",
                Box(2.4, 5.95, 8.53, 0.7), color="link")


def slide_06(prs) -> None:
    notes = """
So how does the receiver know what it missed, if it can never ask?

Two small things replace the missing answer. The first is the number. Each time the sender starts, it picks a random name for that run.
We call that a stream. Inside a stream, events count up from one.
So if the receiver sees 1683 and then 1685, it knows 1684 is missing. It reports that exact number.

The second is the heartbeat. Once a second, the sender sends a tiny packet that says "the last number I sent was this".
That covers the quiet times. If the last event of the night is lost, the heartbeat still gives it away.
And if the heartbeats themselves stop for five seconds, the receiver reports that the link looks down.

The picture is an illustration. In the real run you will see next, nothing was lost.

Takeaway: Numbers show what is missing, and heartbeats show that the link is alive.
"""
    slide = _new(prs, 6, "Numbers and heartbeats replace the missing answer", notes, ACT_HOW)
    add_bullets(slide, [
        "Each sender run gets a random name",
        "Events count up: 1, 2, 3",
        "A heartbeat every second names the last",
        "A skipped number becomes a named gap",
        "No heartbeat means the link is down",
    ], size=BULLET_PT)
    diagrams.sequence_strip(slide, V, [1681, 1682, 1683, 1684, 1685], [1684],
                            "The receiver reports: event 1684 is missing.")


# ------------------------------------------------------------------ Act 3: Follow one event


def slide_07(prs) -> None:
    notes = """
Now let's make it real. For the next few minutes, we follow one log event from start to finish.

I typed one line on the lab's log server. It says "show-and-tell: follow this event across the one-way link".
That line made eight stops. The first four are in Enclave 1: collect, number, frame and send.
Stop five is the tap, in the middle. The last three are in Enclave 2: capture, rebuild and deliver.

The colors match the first slide. Blue is Enclave 1, amber is the link, and green is Enclave 2.
You will see a small bar at the top of each slide, so you always know where we are.

Every terminal card and every screenshot you are about to see is from our lab. The event crossed the link in five milliseconds.

Takeaway: One real event, eight stops, and nothing on these slides is a mock-up.
"""
    slide = _new(prs, 7, "Follow one real log event across the link", notes, ACT_FOLLOW)
    add_bullets(slide, [
        "One line, typed on the log server",
        "Eight stops, start to finish",
        "Every screen is from the lab",
        "It crossed the link in 5 milliseconds",
    ], size=BULLET_PT)
    diagrams.journey(slide, V, JOURNEY_STEPS)


def slide_08(prs) -> None:
    notes = """
Stop one is collect. This happens before our software is involved at all.

At the top of the card is the command I typed. The logger command writes one line to the system log.
The log server runs rsyslog, a standard Linux log service. It is the last hop before our sender.
Other lab hosts reach it through an aggregator, and they keep their own host names.

rsyslog wraps the line in a small JSON record. JSON is a plain text format of names and values.
You can see the host name, the source, the type, and the index the event should go to.
The original line is kept whole, in the field called raw.

Then rsyslog hands that record to our sender over a local connection. If the sender is stopped, rsyslog holds events in a queue on disk.
So a short stop does not lose anything.

Takeaway: The event enters the path with its host, source and type already attached.
"""
    slide = _new(prs, 8, "Stop 1: the log server collects the event", notes, ACT_FOLLOW, stop=1)
    add_bullets(slide, [
        "Hosts send logs to one collector",
        "It adds host, source and type",
        "It hands each event to the sender",
        "A queue on disk covers short stops",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "$ logger -t showtell \"show-and-tell: follow this",
        "    event across the one-way link\"",
        "",
        "The event, as it reaches the sender (shortened):",
        "{\"_time\":1796696833,",
        " \"host\":\"wd2l-logsrv\",",
        " \"source\":\"showtell\",",
        " \"sourcetype\":\"syslog\",",
        " \"index\":\"enclave1\",",
        " \"_raw\":\"Dec  8 02:27:13 wd2l-logsrv showtell[3289]:",
        "   show-and-tell: follow this event across ...\"}",
    ], Box(V.left, V.top, V.width, 4.3), title="Lab log server, 2026-12-08 02:27:13 UTC")


def slide_09(prs) -> None:
    notes = """
Stop two is number. This is the first thing our sender does.

The top of the card is from the sender's own log. When it started, it picked a random name for this run.
The name is the long value that begins 121b. That is the stream.
It also says this is boot 28, and it names the stream before it. So a restart never looks like a loss.

The bottom of the card shows our event's fields. It belongs to that stream, and it is number 1685.
The sender also stamped the time it sent the event. We use that time later to measure the delay across the link.

From this point on, the event has an identity. Stream 121b, number 1685.
Anyone on the far side can ask for it by that name.

Takeaway: A stream name and a number give every event an identity that both sides share.
"""
    slide = _new(prs, 9, "Stop 2: the sender gives the event a number", notes, ACT_FOLLOW,
                 stop=2)
    add_bullets(slide, [
        "Each run has a random stream name",
        "Our event is number 1685",
        "The sender stamps the send time",
        "A restart links to the run before",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "boot 28 after stream 03e347b7cbec010f (last seq 19116)",
        "stream 121bed284fe32dbb: listening on 127.0.0.1:10070,",
        "  sending to 10.255.255.2:5514",
        "",
        "Our event's fields:",
        "wd2l_stream  = 121bed284fe32dbb",
        "wd2l_seq     = 1685",
        "wd2l_tx_time = 1796696833.869",
    ], Box(V.left, V.top, V.width, 3.5), title="The sender's log, then the event's fields")


def slide_10(prs) -> None:
    notes = """
Stop three is frame. The sender packs the event into a packet that can check itself.

Read the strip left to right. First come four fixed letters, WD2L. The receiver drops any packet without them.
Then the version and the type. The version lets the format change later without confusion.
The type says if this is an event or a heartbeat, a "still here" packet.
Then the stream and the number, 1685. The stream is a random name for one sender run.
After a restart there is a new stream, and numbering starts again.
Next is the piece count. Big events are split into pieces. Ours is small, so it is one of one.

The amber fields are the two checks. SHA-256 is a fingerprint of the whole event.
CRC-32 is a quick check of this one packet. If one bit changes on the way, a check will fail.

All of this wrapping is 68 bytes. One normal packet can carry about 1,400 bytes of event.

Takeaway: Each packet says which event it carries and proves that nothing changed.
"""
    slide = _new(prs, 10, "Stop 3: the event is packed into a self-checking packet", notes,
                 ACT_FOLLOW, stop=3)
    diagrams.frame_layout(slide, Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 2.3), [
        ("magic", "WD2L", "head", 1.0),
        ("version, type", "1, data", "head", 1.3),
        ("stream", "121bed28…", "head", 1.3),
        ("number", "1685", "head", 1.0),
        ("piece", "1 of 1", "head", 1.0),
        ("length", "of the event", "head", 1.2),
        ("SHA-256", "of the event", "check", 1.3),
        ("payload", "the event", "data", 1.5),
        ("CRC-32", "of the packet", "check", 1.3),
    ])
    add_bullets(slide, [
        "68 bytes of wrapping around each event",
        "Big events split into numbered pieces",
        "Damage on the way can't go unnoticed",
    ], box=Box(FULL_BOX.left, 4.6, FULL_BOX.width, 2.2), size=BULLET_PT)


def slide_11(prs) -> None:
    notes = """
Stop four is send. The packet leaves the log server through a network port that is set up only to send.

The first two lines of the card show where it goes. The sender's port has one address, and it sends to one other address.
Nothing lives at that other address. It is a dead end. We set its hardware address by hand, so the server never has to ask who is there.

The packets use UDP. UDP is a simple way to send data with no handshake, so nothing has to come back.

The bottom of the card is a filter on that port. It drops everything by default.
It lets out only our packets, from our address, to the dead-end address, on our port number.
So even if something else on the server tried to use that cable, it could not.

Takeaway: The sending port can only send our packets, and only to a place that never answers.
"""
    slide = _new(prs, 11, "Stop 4: the packet leaves through a send-only port", notes,
                 ACT_FOLLOW, stop=4)
    add_bullets(slide, [
        "Packets go to a dead-end address",
        "Nothing there ever answers",
        "The address is fixed by hand",
        "A filter drops all other traffic",
        "UDP needs no handshake",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "eth1  inet 10.255.255.1/30",
        "10.255.255.2 dev eth1 lladdr 02:00:00:00:00:02 PERMANENT",
        "",
        "table netdev wd2l_egress  (egress hook, policy drop)",
        "  accept only:",
        "    ip saddr 10.255.255.1  ip daddr 10.255.255.2",
        "    udp sport 5514  udp dport 5514",
    ], Box(V.left, V.top, V.width, 3.2), title="Lab log server: the sending port")


def slide_12(prs) -> None:
    notes = """
Stop five is the tap. This is the only place where the two enclaves touch.

Follow the top row. The sender's packets travel along a cable toward the dead-end address.
The tap sits on that cable. A tap is a simple device that copies whatever passes through it.

Now follow the arrow down. The copy leaves the tap on one strand of fiber.
Light goes into that strand at the tap, and it comes out in Enclave 2. There is no second strand, so no light can travel the other way.
That is why I say the rule is enforced by physics.

One honest note. Our lab hosts are virtual machines, so the lab uses a virtual switch that copies traffic the same way.
A real tap and a real fiber are the first step in the plan.

Takeaway: The enclaves meet at one tap and one strand, and nothing can travel back.
"""
    slide = _new(prs, 12, "Stop 5: the tap copies it onto one fiber strand", notes, ACT_FOLLOW,
                 stop=5)
    add_bullets(slide, [
        "The tap copies every packet",
        "The copy leaves on one fiber strand",
        "Light only travels toward Enclave 2",
        "No strand exists to carry data back",
        "In the lab, a virtual switch copies",
    ], size=BULLET_PT)
    diagrams.tap_detail(slide, V)


def slide_13(prs) -> None:
    notes = """
Stop six is capture. We are now in Enclave 2.

The top of the card is the port that listens to the fiber. Look at what it lacks. It has no network address at all.
The word NOARP means it will not even answer the question "who is there". It only listens.
Below that is a filter that drops anything the host tries to send out of that port. So we have two more locks on top of the fiber.

The first thing we do with a packet is save it. A standard tool called tcpdump writes every packet to a file on disk.
That file is our safety net. If the receiver is stopped for a while, we replay the file later, and nothing is lost.

The last lines are from the software lab. It counted the frames Enclave 2 tried to send back. The count was zero.

Takeaway: Enclave 2 only listens, and it saves every packet before doing anything else.
"""
    slide = _new(prs, 13, "Stop 6: Enclave 2 listens, and can't talk back", notes, ACT_FOLLOW,
                 stop=6)
    add_bullets(slide, [
        "The listening port has no address",
        "A filter drops anything it sends",
        "Every packet is saved to disk first",
        "The saved copy allows a later replay",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "eth1: <BROADCAST,MULTICAST,NOARP,PROMISC,UP,LOWER_UP>",
        "      (no IP address)",
        "table netdev wd2l_notx  (egress hook, policy drop)",
        "",
        "archive: /var/lib/wd2l/pcap/cap-20261208022457.pcap",
        "",
        "Software lab, 5,001 events:",
        "== frames Enclave 2 tried to send: 0",
        "== frames sent back toward Enclave 1 from Enclave 2: 0",
    ], Box(V.left, V.top, V.width, 3.8), title="Lab receiver: the capture port")


def slide_14(prs) -> None:
    notes = """
Stop seven is rebuild. The receiver does not trust a packet until it passes four checks.

First, the CRC-32 must match. That tells us this packet was not damaged on the way.
Second, all the pieces must be here. Our event is one piece. A big event waits until every piece has arrived, then they are joined.
Third, the SHA-256 fingerprint must match. That proves the whole event is exactly what the sender packed.
Fourth, the number must be the next one in line. If it is not, the receiver waits two seconds, then reports the gap.

A packet that fails a check is dropped and counted. The event it carried becomes a named gap.
A packet that arrives twice is dropped too. So nothing damaged and nothing doubled reaches the SIEM.

Our event passed all four.

Takeaway: Only events that pass every check are delivered, and every failure is reported.
"""
    slide = _new(prs, 14, "Stop 7: the receiver checks the event before trusting it", notes,
                 ACT_FOLLOW, stop=7)
    add_bullets(slide, [
        "Damaged packets are dropped and counted",
        "A failed check becomes a named gap",
        "Duplicates are dropped",
        "Nothing unchecked reaches the SIEM",
    ], size=BULLET_PT)
    diagrams.checklist(slide, V, [
        ("CRC-32 matches", "The packet was not damaged on the way"),
        ("All the pieces are here", "A split event is joined back together"),
        ("SHA-256 matches", "The event is exactly what was sent"),
        ("The number is next in line", "Nothing before it was skipped"),
    ], "Event 1685: intact and in order. Deliver it.")


def slide_15(prs) -> None:
    notes = """
Stop eight is deliver. Here is our event in the lab's SIEM, which is Splunk.

Read the line in the screenshot. It is the same line I typed, with nothing added and nothing removed.
Under it you can see the host, the source and the type. They are the ones the log server attached at stop one.
So a search that worked in Enclave 1 works the same way here.

The tiles show what the path added. The event kept its number, 1685.
It took five milliseconds to cross the link. From typing the line to finding it in a search took about seven seconds.
And the log line itself has zero changes.

Those extra fields stay with the event. So anyone can measure the delay, or ask for an event by its number, at any time.

Takeaway: The event arrives unchanged, searchable the usual way, and it keeps its number.
"""
    slide = _new(prs, 15, "Stop 8: the event lands in the SIEM, unchanged", notes, ACT_FOLLOW,
                 stop=8)
    add_image(slide, _img("event-in-siem.png"), Box(FULL_BOX.left, 2.05, FULL_BOX.width, 1.75),
              caption="The event in the lab's SIEM, with its original host, source and type")
    diagrams.stat_tiles(slide, Box(FULL_BOX.left, 3.95, FULL_BOX.width, 2.9), [
        ("1685", "its number, kept"),
        ("5 ms", "to cross the link"),
        ("About 7 s", "from typed to searchable"),
        ("0", "changes to the log line"),
    ])


def slide_16(prs) -> None:
    notes = """
That was the happy path. Now let's break it on purpose.

This is our software lab. We told it to drop one percent of the packets on the link. Then we sent 5,001 events.

Read the card. 4,894 events arrived. The receiver reported 107 as gaps, each with its number.
Add them up and you get 5,001. Every event is accounted for.

The reconcile line is an hourly check that compares what was sent with what the SIEM holds. Here it says "not balanced", which is correct.
The fault line says amber, at the boundary. The boundary is the tap and the fiber. So the dashboard points at the right place.

In production we would then send those 107 events again, from the stored copy in Enclave 1.

The last line is the lab's own verdict.

Takeaway: When packets are lost, we know how many, which ones, and where to look.
"""
    slide = _new(prs, 16, "When packets are lost, the loss has a name", notes, ACT_FOLLOW)
    add_bullets(slide, [
        "We dropped 1% of packets on purpose",
        "4,894 arrived; 107 were reported missing",
        "4,894 plus 107 equals 5,001",
        "The fault pointed at the boundary",
        "Missing numbers can be sent again",
    ], size=BULLET_PT)
    add_terminal(slide, [
        "reconcile:       70c45573031129b6 cut 5001 NOT balanced",
        "sent:            5001",
        "received:        4894",
        "duplicates:      0",
        "gaps (reported): 107",
        "kernel drops:    0",
        "PASS: every event arrived intact or is accounted for",
        "      in a reported gap",
        "fault records:       [('amber', 'boundary', 9)]",
    ], Box(V.left, V.top, V.width, 3.8), title="Software lab: lab/run-lab.sh --loss 1")


# ------------------------------------------------------------------ Act 4: Why it matters


def slide_17(prs) -> None:
    notes = """
All of those health records feed one dashboard. This is a real screenshot from the lab.

Start with the green row in the middle. It has six boxes, one for each segment of the path.
From left to right they are the input, the sender, the boundary, the capture, the receiver and the SIEM.
When something breaks, one box turns red. That tells the on-call person which team to call.

The top row answers quick questions. Is the transfer working? When did we last hear from the receiver? Can we trust the clocks?

Two tiles are not green, and I want to be honest about them. The red 523 is old events from early test runs, which we never sent again.
It stays red until someone accepts that loss. Newer releases have a command for that, which keeps the record.
Reconciliation says unknown because the lab had been switched off, so no hourly check had run yet.

Takeaway: One screen says whether logs are flowing and, if not, where the fault is.
"""
    slide = _new(prs, 17, "One dashboard says where the fault is", notes, ACT_MATTERS)
    add_image(slide, _img("dashboard-top.png"), Box(FULL_BOX.left, 2.05, FULL_BOX.width, 3.85),
              caption="The lab's state-of-health dashboard, 2026-12-08 (times in UTC)")
    add_callout(slide, "Six boxes, one per segment of the path. A fault turns its box red.",
                Box(2.4, 6.05, 8.53, 0.7), color="e2")


def slide_18(prs) -> None:
    notes = """
Here is the comparison in one table. Both columns use the same one-way link. The difference is what you know afterwards.

Did every event arrive? With plain one-way syslog, there is no way to know. With wd2l, the answer is yes or no for each number.

Was an event damaged? Plain syslog has only a basic checksum. We add two checks, one for each packet and one for each whole event.

Is the link alive? With plain syslog, silence could mean a broken cable or a quiet night. We send a heartbeat every second.

Can lost events come back? Without numbers, you would be guessing which ones to send. We replay the exact missing numbers.

Where is the fault? We name one of six segments.

None of this needs a special appliance. It is two small programs, a tap and a cable.

Takeaway: The link is the same, but now we can prove what crossed it.
"""
    slide = _new(prs, 18, "Same one-way link, far more certainty", notes, ACT_MATTERS)
    add_table(
        slide,
        ["The question", "Plain one-way syslog", "wd2l"],
        [
            ["Did every event arrive?", "No way to know", "Yes or no, for each number"],
            ["Was an event damaged?", "A basic checksum only", "Two checks catch it"],
            ["Is the link alive?", "Silence could mean anything", "A heartbeat every second"],
            ["Can lost events come back?", "Only by guessing", "Replay the exact numbers"],
            ["Where is the fault?", "Unknown", "One of six named segments"],
        ],
        Box(FULL_BOX.left, FULL_BOX.top, FULL_BOX.width, 4.4),
        col_widths=[2.2, 2.4, 2.6],
        highlight_col=2,
    )
    table = next(s for s in slide.shapes if s.name == "visual:table").table
    for row in table.rows:
        for cell in row.cells:
            for para in cell.text_frame.paragraphs:
                for run in para.runs:
                    run.font.size = Pt(18)


def slide_19(prs) -> None:
    notes = """
So how do we get from a lab to production? I see six steps, and each one is useful by itself.

Read the staircase from the bottom. Step one is the network. We install a real tap and connect one fiber strand.
Step two is the log server. We point it at our sender, so every host's logs enter the path.
Those two are in blue because that is where I would start. They replace the parts our lab only imitates.

Step three is the retention server. It keeps a copy of every event for a year, so we can always send one again.
Step four is the capture and the receiver in Enclave 2. Step five is the dashboard and the alerts.

Step six is practice. We pull the cable on purpose and prove, on our own hardware, that the loss is reported.

The software is packaged, and the install guides are written.

Takeaway: Six small steps take this from a lab to production, starting with the tap.
"""
    slide = _new(prs, 19, "From proof of concept to production in six steps", notes,
                 ACT_MATTERS)
    diagrams.staircase(slide, FULL_BOX, [
        ("Install the tap and fiber", "The network",
         "A one-way path enforced by hardware, not by settings"),
        ("Point the log server at the sender", "Enclave 1",
         "Every host's logs enter the path"),
        ("Stand up the retention server", "Enclave 1",
         "A stored copy to send again from, for a year"),
        ("Deploy the capture and the receiver", "Enclave 2",
         "Events land in the SIEM, checked and numbered"),
        ("Turn on the dashboard and alerts", "Enclave 2",
         "Operators see where a fault is"),
        ("Run loss and outage drills", "Both enclaves",
         "Proof on our own hardware that no loss is silent"),
    ], start_with=2)


def slide_20(prs) -> None:
    notes = """
Let me bring it back to where we started.

Some networks can only send. Until now, that meant we could not be sure their logs arrived.
With wd2l, every event gets a number, every packet checks itself, and every gap is named. You saw one real event make all eight stops.
You saw a loss get counted, down to the last event.

It works in the lab today. The software is packaged, the guides are written, and the tests run on every change.
What we don't have yet is a real tap, a real fiber and real volume.

So here is my ask. I would like us to build this for real, starting with the tap and the log server.
If one of the eight stops caught your eye, come and talk to me. I have backup slides for the details.

What questions do you have?

Takeaway: It works, it is ready to build, and I would like your help to build it.
"""
    slide = _new(prs, 20, "Let's build it for real", notes, ACT_MATTERS)
    add_bullets(slide, [
        "The design works end to end today",
        "Every event is delivered or named",
        "Packages and guides are ready",
        "Next: a tap, a fiber, real volume",
        "Who wants to help build it?",
    ], size=BULLET_PT)
    diagrams.whole_path(slide, V, steps=True)


def build_core(prs) -> None:
    """Add the 20 core slides, in order."""
    for build in (slide_01, slide_02, slide_03, slide_04, slide_05, slide_06, slide_07,
                  slide_08, slide_09, slide_10, slide_11, slide_12, slide_13, slide_14,
                  slide_15, slide_16, slide_17, slide_18, slide_19, slide_20):
        build(prs)
