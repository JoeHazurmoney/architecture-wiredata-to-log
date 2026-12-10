"""Tests for the native diagrams."""
import pytest
from pptx.enum.dml import MSO_FILL, MSO_LINE
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.util import Emu

from deck import diagrams
from deck.primitives import add_slide, new_presentation
from deck.theme import COLORS, FULL_BOX, TEXT_PAIRS, VISUAL_BOX, Box, contrast_ratio

SAMPLE_STEPS = [
    ("Install the tap and fiber", "The network", "A one-way path enforced by hardware"),
    ("Point the log server at the sender", "Enclave 1", "Every host's logs enter the path"),
    ("Stand up the retention server", "Enclave 1", "A stored copy to send again from"),
]
SAMPLE_TILES = [
    ("5,001", "events sent"),
    ("5,001", "events received"),
    ("0", "gaps and duplicates"),
    ("17 ms", "slowest link crossing"),
    ("0", "frames sent back"),
]
SAMPLE_COLUMNS = [
    ("Proven: the software lab", "e1", ["The whole path on one machine", "Faults injected"]),
    ("Proven: the lab hosts", "e2", ["A real log server in", "A real SIEM out"]),
    ("Next: real hardware", "link", ["A real network tap and fiber"]),
    ("Other", "plain", ["One line"]),
]
SAMPLE_FIELDS = [
    ("magic", "WD2L", "head", 1.0),
    ("stream", "121bed28", "head", 1.3),
    ("number", "1685", "head", 1.0),
    ("SHA-256", "of the event", "check", 1.3),
    ("payload", "the event", "data", 1.5),
    ("CRC-32", "of the packet", "check", 1.3),
]
SAMPLE_CHECKS = [
    ("CRC-32 matches", "The packet was not damaged on the way"),
    ("SHA-256 matches", "The event is exactly what was sent"),
]
STOPS = ["Collect", "Number", "Frame", "Send", "Tap", "Capture", "Rebuild", "Deliver"]

# (case id, function name, keyword arguments).
CASES = [
    ("whole_path", "whole_path", {}),
    ("whole_path_steps", "whole_path", {"steps": True}),
    ("whole_path_detail", "whole_path", {"detail": True}),
    ("ack_vs_oneway", "ack_vs_oneway", {}),
    ("two_outcomes", "two_outcomes", {}),
    ("columns", "columns", {"cols": SAMPLE_COLUMNS[:3]}),
    ("sequence_strip", "sequence_strip",
     {"numbers": [1681, 1682, 1683, 1684, 1685], "missing": [1684],
      "verdict": "The receiver reports: event 1684 is missing."}),
    ("frame_layout", "frame_layout", {"fields": SAMPLE_FIELDS}),
    ("tap_detail", "tap_detail", {}),
    ("host_path", "host_path", {}),
    ("checklist", "checklist", {"items": SAMPLE_CHECKS, "result": "Deliver it."}),
    ("journey", "journey", {"labels": STOPS}),
    ("staircase", "staircase", {"steps": SAMPLE_STEPS}),
    ("staircase_start_0", "staircase", {"steps": SAMPLE_STEPS, "start_with": 0}),
    ("stat_tiles", "stat_tiles", {"tiles": SAMPLE_TILES}),
    ("stat_tiles_three", "stat_tiles", {"tiles": SAMPLE_TILES[:3]}),
]
BOXES = [("visual", VISUAL_BOX), ("full", FULL_BOX)]
TOLERANCE_IN = 0.01
MIN_PT = 14


def inches(emu):
    return Emu(emu).inches


def draw(func_name, kwargs, box):
    prs = new_presentation()
    slide = add_slide(prs, headline="A headline", notes="Notes.")
    before = len(slide.shapes)
    result = getattr(diagrams, func_name)(slide, box, **kwargs)
    return slide, before, result


def drawn_group(func_name, kwargs, box):
    slide, before, _ = draw(func_name, kwargs, box)
    groups = [s for s in slide.shapes if s.shape_type == MSO_SHAPE_TYPE.GROUP]
    assert len(groups) == 1
    return groups[0]


def named(group, name):
    found = [s for s in group.shapes if s.name == name]
    assert len(found) == 1, f"expected one shape named {name!r}, got {len(found)}"
    return found[0]


def runs_of(group):
    for shape in group.shapes:
        if shape.has_text_frame:
            for para in shape.text_frame.paragraphs:
                for run in para.runs:
                    if run.text.strip():
                        yield shape, run


def fill_hex(shape):
    """The solid fill of a shape, or the white slide background when it has none."""
    if shape.fill.type == MSO_FILL.SOLID:
        return str(shape.fill.fore_color.rgb)
    return COLORS["bg"]


@pytest.mark.parametrize("box_id,box", BOXES)
@pytest.mark.parametrize("case_id,func_name,kwargs", CASES)
def test_diagram_is_one_named_group(case_id, func_name, kwargs, box_id, box):
    slide, before, result = draw(func_name, kwargs, box)
    assert result is None
    assert len(slide.shapes) == before + 1
    group = slide.shapes[-1]
    assert group.shape_type == MSO_SHAPE_TYPE.GROUP
    assert group.name == f"visual:{func_name}"
    assert len(group.shapes) > 0


@pytest.mark.parametrize("box_id,box", BOXES)
@pytest.mark.parametrize("case_id,func_name,kwargs", CASES)
def test_diagram_stays_in_box(case_id, func_name, kwargs, box_id, box):
    group = drawn_group(func_name, kwargs, box)
    for shape in group.shapes:
        left, top = inches(shape.left), inches(shape.top)
        right, bottom = left + inches(shape.width), top + inches(shape.height)
        where = f"{shape.name} ({left:.2f},{top:.2f})-({right:.2f},{bottom:.2f})"
        assert left >= box.left - TOLERANCE_IN, where
        assert top >= box.top - TOLERANCE_IN, where
        assert right <= box.left + box.width + TOLERANCE_IN, where
        assert bottom <= box.top + box.height + TOLERANCE_IN, where


@pytest.mark.parametrize("box_id,box", BOXES)
@pytest.mark.parametrize("case_id,func_name,kwargs", CASES)
def test_diagram_text_size(case_id, func_name, kwargs, box_id, box):
    group = drawn_group(func_name, kwargs, box)
    seen = 0
    for shape, run in runs_of(group):
        seen += 1
        assert run.font.size is not None, f"{shape.name}: run {run.text!r} has no size"
        assert run.font.size.pt >= MIN_PT, f"{shape.name}: {run.text!r} is {run.font.size.pt} pt"
    assert seen > 0


@pytest.mark.parametrize("box_id,box", BOXES)
@pytest.mark.parametrize("case_id,func_name,kwargs", CASES)
def test_diagram_text_contrast(case_id, func_name, kwargs, box_id, box):
    """Every text color on its fill is a listed pair and passes 4.5 to 1."""
    listed = {(fg, bg) for _, fg, bg in TEXT_PAIRS}
    group = drawn_group(func_name, kwargs, box)
    for shape, run in runs_of(group):
        fg, bg = str(run.font.color.rgb), fill_hex(shape)
        assert (fg, bg) in listed, f"{shape.name}: {fg} on {bg} is not in TEXT_PAIRS"
        assert contrast_ratio(fg, bg) >= 4.5, f"{shape.name}: {fg} on {bg}"


@pytest.mark.parametrize("case_id,func_name,kwargs", CASES)
def test_diagram_words_fit_their_shape(case_id, func_name, kwargs):
    """The longest word, at a generous 0.6 em a character, fits the shape's width."""
    group = drawn_group(func_name, kwargs, VISUAL_BOX)
    for shape, run in runs_of(group):
        frame = shape.text_frame
        usable = inches(shape.width) - inches(frame.margin_left) - inches(frame.margin_right)
        word = max(run.text.split(), key=len)
        need = len(word) * run.font.size.pt * 0.6 / 72
        assert need <= usable + TOLERANCE_IN, (
            f"{shape.name}: {word!r} needs {need:.2f} in, shape has {usable:.2f} in"
        )


def test_whole_path_has_two_enclaves_and_one_link():
    group = drawn_group("whole_path", {}, FULL_BOX)
    assert named(group, "zone:e1").text_frame.text.startswith("Enclave 1")
    assert named(group, "zone:e2").text_frame.text.startswith("Enclave 2")
    assert named(group, "link:name").text_frame.text == "One-way link"
    assert not [s for s in group.shapes if s.name == "arrow:no-return"]


def test_whole_path_detail_shows_no_path_back():
    group = drawn_group("whole_path", {"detail": True}, FULL_BOX)
    assert named(group, "arrow:no-return").line.dash_style == MSO_LINE.DASH
    assert named(group, "link:no-return").text_frame.text == "No path back"
    parts = [s.text_frame.text for s in group.shapes if s.name.startswith("block:")]
    assert parts == ["Log sources", "Aggregator", "Sender", "Capture", "Receiver", "SIEM"]


def test_whole_path_steps_marks_one_to_eight_in_order():
    group = drawn_group("whole_path", {"steps": True}, VISUAL_BOX)
    marks = sorted((s for s in group.shapes if s.name.startswith("step:")),
                   key=lambda s: int(s.name.split(":")[1]))
    assert [m.text_frame.text for m in marks] == [str(n) for n in range(1, 9)]
    lefts = [m.left for m in marks]
    assert lefts == sorted(lefts)
    # Stops 1 to 4 sit under Enclave 1, 5 under the link, 6 to 8 under Enclave 2.
    e1, e2 = named(group, "zone:e1"), named(group, "zone:e2")
    for n, m in enumerate(marks, start=1):
        centre = m.left + m.width / 2
        if n <= 4:
            assert e1.left <= centre <= e1.left + e1.width
        elif n == 5:
            assert e1.left + e1.width < centre < e2.left
        else:
            assert e2.left <= centre <= e2.left + e2.width


def test_host_path_keeps_one_host_name_across_every_hop():
    group = drawn_group("host_path", {}, FULL_BOX)
    hops = [named(group, f"hop:{n}") for n in range(1, 8)]
    assert [h.text_frame.paragraphs[0].text for h in hops] == [
        "Source host", "Forwarder", "Log aggregator", "rsyslog", "wd2l sender",
        "wd2l receiver", "SIEM"]
    assert [named(group, f"host:{n}").text_frame.text for n in range(1, 8)] == ["host=homepc"] * 7
    assert "wd2l-logsrv" in hops[3].text_frame.text
    # The one-way link sits between the sender and the receiver.
    link = named(group, "arrow:link")
    assert hops[4].left + hops[4].width <= link.left
    assert link.left + link.width <= hops[5].left


def test_two_outcomes_never_draws_an_arrow_to_silent_loss():
    group = drawn_group("two_outcomes", {}, VISUAL_BOX)
    arrows = sorted(s.name for s in group.shapes if s.name.startswith("arrow:"))
    assert arrows == ["arrow:delivered", "arrow:lost"]
    assert named(group, "outcome:silent").line.dash_style == MSO_LINE.DASH


def test_sequence_strip_marks_only_the_missing_number():
    kwargs = {"numbers": [1, 2, 3, 4], "missing": [3], "verdict": "Event 3 is missing."}
    group = drawn_group("sequence_strip", kwargs, VISUAL_BOX)
    states = {s.name: s.text_frame.text.split("\n")[-1].split("\x0b")[-1]
              for s in group.shapes if s.name.startswith("seq:")}
    assert sorted(states) == ["seq:1", "seq:2", "seq:3", "seq:4"]
    assert "missing" in named(group, "seq:3").text_frame.text
    assert all("arrived" in named(group, f"seq:{n}").text_frame.text for n in (1, 2, 4))
    assert "last sent = 4" in named(group, "heartbeat").text_frame.text


def test_frame_layout_keeps_field_order_and_wraps_when_narrow():
    wide = drawn_group("frame_layout", {"fields": SAMPLE_FIELDS}, FULL_BOX)
    narrow = drawn_group("frame_layout", {"fields": SAMPLE_FIELDS}, VISUAL_BOX)
    for group in (wide, narrow):
        cells = sorted((s for s in group.shapes if s.name.startswith("field:")),
                       key=lambda s: int(s.name.split(":")[1]))
        assert [c.text_frame.paragraphs[0].text for c in cells] == [f[0] for f in SAMPLE_FIELDS]
    assert len({s.top for s in wide.shapes if s.name.startswith("field:")}) == 1
    assert len({s.top for s in narrow.shapes if s.name.startswith("field:")}) == 2


def test_journey_has_eight_numbered_stops():
    group = drawn_group("journey", {"labels": STOPS}, FULL_BOX)
    stops = sorted((s for s in group.shapes if s.name.startswith("stop:")),
                   key=lambda s: int(s.name.split(":")[1]))
    assert [s.text_frame.text for s in stops] == STOPS
    assert len([s for s in group.shapes if s.name.startswith("num:")]) == 8


def test_checklist_has_one_row_per_item_and_a_result():
    group = drawn_group("checklist", {"items": SAMPLE_CHECKS, "result": "Deliver it."},
                        VISUAL_BOX)
    rows = [s for s in group.shapes if s.name in ("check:1", "check:2")]
    assert len(rows) == 2
    assert named(group, "result").text_frame.text == "Deliver it."


def test_staircase_rises_and_highlights_the_first_steps():
    group = drawn_group("staircase", {"steps": SAMPLE_STEPS, "start_with": 2}, FULL_BOX)
    steps = [named(group, f"step:{n}") for n in (1, 2, 3)]
    assert steps[0].top > steps[1].top > steps[2].top
    solid = [str(s.fill.fore_color.rgb) == COLORS["e1"] for s in steps]
    assert solid == [True, True, False]


@pytest.mark.parametrize("func,kwargs", [
    ("staircase", {"steps": []}),
    ("stat_tiles", {"tiles": []}),
    ("columns", {"cols": []}),
    ("frame_layout", {"fields": []}),
    ("checklist", {"items": [], "result": "x"}),
])
def test_empty_input_is_rejected(func, kwargs):
    with pytest.raises(ValueError):
        draw(func, kwargs, VISUAL_BOX)
