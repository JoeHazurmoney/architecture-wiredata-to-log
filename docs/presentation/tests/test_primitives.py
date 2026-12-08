"""Tests for the theme and the slide primitives."""
import pytest
from PIL import Image
from pptx.dml.color import RGBColor
from pptx.enum.dml import MSO_FILL
from pptx.util import Emu

from deck.primitives import (
    add_bullets,
    add_callout,
    add_image,
    add_journey_bar,
    add_slide,
    add_table,
    add_terminal,
    new_presentation,
)
from deck.theme import COLORS, TERMINAL_FG, TERMINAL_OK, TEXT_PAIRS, Box, contrast_ratio


def make_slide(**kwargs):
    prs = new_presentation()
    args = {"headline": "A headline", "notes": "Notes text."}
    args.update(kwargs)
    return add_slide(prs, **args)


def shape_named(container, name):
    found = [s for s in container.shapes if s.name == name]
    assert len(found) == 1, f"expected one shape named {name!r}, got {len(found)}"
    return found[0]


def inches(emu):
    return Emu(emu).inches


def test_add_bullets_rejects_six():
    slide = make_slide()
    with pytest.raises(ValueError):
        add_bullets(slide, ["one", "two", "three", "four", "five", "six"])


def test_add_bullets_rejects_long_bullet():
    slide = make_slide()
    with pytest.raises(ValueError):
        add_bullets(slide, ["one two three four five six seven eight nine ten"])


def test_add_bullets_accepts_nine_words_and_names_shape():
    slide = make_slide()
    add_bullets(slide, ["one two three four five six seven eight nine", "short"])
    box = shape_named(slide, "bullets")
    assert len(box.text_frame.paragraphs) == 2


def test_slide_has_named_parts():
    slide = make_slide(headline="Why it matters", notes="My notes.", act="Act 1", number="3")
    for name in ("act", "headline", "number"):
        shape_named(slide, name)
    assert shape_named(slide, "headline").text_frame.text == "Why it matters"
    assert shape_named(slide, "act").text_frame.text == "Act 1"
    assert shape_named(slide, "number").text_frame.text == "3"
    assert slide.notes_slide.notes_text_frame.text == "My notes."


def test_slide_omits_act_and_number_when_none():
    slide = make_slide()
    names = {s.name for s in slide.shapes}
    assert "headline" in names
    assert "act" not in names
    assert "number" not in names


def test_image_fits_box(tmp_path):
    path = tmp_path / "test.png"
    Image.new("RGB", (1440, 960), "#336699").save(path)
    slide = make_slide()
    box = Box(1, 2, 6, 3)
    add_image(slide, path, box)
    pic = shape_named(slide, "visual:image")
    left, top = inches(pic.left), inches(pic.top)
    width, height = inches(pic.width), inches(pic.height)
    tol = 0.001
    assert left >= box.left - tol and top >= box.top - tol
    assert left + width <= box.left + box.width + tol
    assert top + height <= box.top + box.height + tol
    assert abs(width / height - 1440 / 960) / (1440 / 960) < 0.01
    # centred inside the box
    assert abs((left + width / 2) - (box.left + box.width / 2)) < tol
    assert abs((top + height / 2) - (box.top + box.height / 2)) < tol


def test_image_caption_stays_inside_box(tmp_path):
    path = tmp_path / "test.png"
    Image.new("RGB", (1440, 960), "#336699").save(path)
    slide = make_slide()
    box = Box(1, 2, 6, 3)
    add_image(slide, path, box, caption="A caption")
    pic = shape_named(slide, "visual:image")
    cap = shape_named(slide, "caption")
    assert cap.text_frame.text == "A caption"
    assert cap.text_frame.paragraphs[0].runs[0].font.size.pt >= 12
    assert inches(cap.top) >= inches(pic.top + pic.height) - 0.001
    assert inches(cap.top + cap.height) <= box.top + box.height + 0.001


def test_journey_bar_marks_current():
    slide = make_slide()
    add_journey_bar(slide, 3)
    group = shape_named(slide, "journey")
    steps = list(group.shapes)
    assert len(steps) == 8
    navy = RGBColor.from_string(COLORS["navy"])
    filled = [
        i + 1
        for i, s in enumerate(steps)
        if s.fill.type == MSO_FILL.SOLID and s.fill.fore_color.rgb == navy
    ]
    assert filled == [3]
    for s in steps:
        for para in s.text_frame.paragraphs:
            for run in para.runs:
                assert run.font.size.pt >= 12


def test_journey_bar_without_current_fills_nothing():
    slide = make_slide()
    add_journey_bar(slide, None)
    group = shape_named(slide, "journey")
    assert all(s.fill.type != MSO_FILL.SOLID for s in group.shapes)


def test_terminal_is_a_named_group():
    slide = make_slide()
    add_terminal(slide, ["$ run", "OK done", "PASS all", "TRACE OK 3"], Box(1, 2, 6, 3), title="demo")
    group = shape_named(slide, "visual:terminal")
    assert group.shape_type is not None
    text = " ".join(s.text_frame.text for s in group.shapes if s.has_text_frame)
    assert "OK done" in text and "demo" in text


def test_terminal_green_matches_whole_tokens_only():
    lines = ["OK done", "TRACE OK 16/16", "PASS: all", "OK", "OKAY", "PASSED", "PASSWORD x", "TRACE OKAY"]
    slide = make_slide()
    add_terminal(slide, lines, Box(1, 2, 6, 3))
    group = shape_named(slide, "visual:terminal")
    text_box = next(s for s in group.shapes if s.name == "terminal:text")
    colors = {
        p.runs[0].text: str(p.runs[0].font.color.rgb) for p in text_box.text_frame.paragraphs
    }
    green = {"OK done", "TRACE OK 16/16", "PASS: all", "OK"}
    for line in lines:
        expected = TERMINAL_OK if line in green else TERMINAL_FG
        assert colors[line] == expected, line


def test_table_rejects_ragged_rows():
    slide = make_slide()
    with pytest.raises(ValueError):
        add_table(slide, ["A", "B"], [["1", "2"], ["3"]], Box(1, 2, 6, 2))
    with pytest.raises(ValueError):
        add_table(slide, ["A", "B"], [["1", "2", "3"]], Box(1, 2, 6, 2))


def test_table_is_named_and_sized():
    slide = make_slide()
    add_table(
        slide,
        ["A", "B"],
        [["1", "2"], ["3", "4"]],
        Box(1, 2, 6, 2),
        col_widths=[1, 3],
        highlight_col=1,
    )
    frame = shape_named(slide, "visual:table")
    table = frame.table
    assert len(table.rows) == 3 and len(table.columns) == 2
    assert abs(inches(sum(c.width for c in table.columns)) - 6) < 0.001
    assert table.columns[1].width > table.columns[0].width


def test_callout_is_named():
    slide = make_slide()
    add_callout(slide, "Careful", Box(1, 2, 3, 0.6))
    assert shape_named(slide, "callout").text_frame.text == "Careful"


def test_text_contrast():
    pairs = [
        (COLORS["ink"], COLORS["bg"]),
        (COLORS["navy"], COLORS["bg"]),
        (COLORS["muted"], COLORS["bg"]),
        ("E5E7EB", "111827"),
        ("FFFFFF", COLORS["navy"]),
        (COLORS["accent"], COLORS["panel"]),
    ]
    for fg, bg in pairs:
        assert contrast_ratio(fg, bg) >= 4.5, (fg, bg)


def test_every_primitive_text_pair_passes():
    assert TEXT_PAIRS, "theme must list the text/fill pairs the primitives use"
    for name, fg, bg in TEXT_PAIRS:
        assert contrast_ratio(fg, bg) >= 4.5, (name, fg, bg)


def test_contrast_ratio_known_values():
    assert contrast_ratio("000000", "FFFFFF") == pytest.approx(21.0)
    assert contrast_ratio("FFFFFF", "FFFFFF") == pytest.approx(1.0)
