"""Tests for the built deck: the 20 core slides and the rules every slide follows."""
import re

import pytest
from pptx.enum.dml import MSO_FILL
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.util import Emu

from deck.theme import COLORS, SLIDE_H_IN, SLIDE_W_IN

CORE_COUNT = 20
BACKUP_COUNT = 15
MIN_BACKUP_NOTES_WORDS = 40
MAX_BACKUP_NOTES_WORDS = 120
MIN_BODY_PT = 14
MIN_SMALL_PT = 12
# Backup slide number -> the core slide it supports. B11 (the glossary) supports none.
BACKUP_SUPPORTS = {1: 3, 2: 6, 3: 10, 4: 13, 5: 15, 6: 16, 7: 17, 8: 17, 9: 4, 10: 19, 12: 8, 13: 8,
                   14: 17, 15: 16}
MAX_HEADLINE_WORDS = 12
MAX_BULLETS = 5
MAX_BULLET_WORDS = 9
MIN_CORE_NOTES_WORDS = 100
MAX_CORE_NOTES_WORDS = 180
MAX_CORE_NOTES_TOTAL = 3300
MAX_SENTENCE_WORDS = 30
MIN_PX_PER_INCH = 90
# The screenshots are captured at twice the screen size. Shown denser than this, their
# text is too small to read.
MAX_BACKUP_PX_PER_INCH = 260
TOLERANCE_IN = 0.01
SENTENCE_END = re.compile(r"(?<=[.?!])(?:\s+|$)")
BANNED = ("government", "military")
SECRET_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (r"glpat-", r"password", r"token=", r"BEGIN .*PRIVATE KEY", r"secret:")
]


def named(shapes, name):
    return [s for s in shapes if s.name == name]


def headline_of(slide):
    found = named(slide.shapes, "headline")
    assert len(found) == 1, "a slide needs exactly one headline"
    return found[0].text_frame.text


def notes_of(slide):
    return slide.notes_slide.notes_text_frame.text


def core_slides(prs):
    slides = list(prs.slides)
    count = len(slides)
    for i, slide in enumerate(slides):
        if headline_of(slide).strip() == "Backup":
            count = i
            break
    return slides[:count]


def divider_index(prs):
    found = [i for i, s in enumerate(prs.slides) if headline_of(s).strip() == "Backup"]
    assert len(found) == 1, "the deck needs exactly one divider headlined Backup"
    return found[0]


def backup_slides(prs):
    """The slides after the divider."""
    return list(prs.slides)[divider_index(prs) + 1:]


def backup_by_headline(prs, headline):
    """The one backup slide with this headline (the tests don't depend on slide numbers)."""
    found = [s for s in backup_slides(prs) if headline_of(s) == headline]
    assert len(found) == 1, f"expected one backup slide headlined {headline!r}"
    return found[0]


def walk(shapes):
    """Every shape, including the children of groups."""
    for shape in shapes:
        yield shape
        if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
            yield from walk(shape.shapes)


def all_text(slide):
    """Slide text (shapes, groups, tables) followed by the notes."""
    parts = []
    for shape in walk(slide.shapes):
        if shape.has_text_frame:
            parts.append(shape.text_frame.text)
        if getattr(shape, "has_table", False) and shape.has_table:
            for row in shape.table.rows:
                for cell in row.cells:
                    parts.append(cell.text_frame.text)
    parts.append(notes_of(slide))
    return "\n".join(parts)


def words(text):
    return len(text.split())


def test_core_count(prs):
    assert len(core_slides(prs)) == CORE_COUNT


def test_headline_length(prs):
    for n, slide in enumerate(prs.slides, start=1):
        headline = headline_of(slide)
        assert 0 < words(headline) <= MAX_HEADLINE_WORDS, f"slide {n}: {headline!r}"


def test_bullets_rules(prs):
    for n, slide in enumerate(prs.slides, start=1):
        for shape in named(slide.shapes, "bullets"):
            paras = [p.text for p in shape.text_frame.paragraphs]
            assert 0 < len(paras) <= MAX_BULLETS, f"slide {n}: {len(paras)} bullets"
            for text in paras:
                assert words(text) <= MAX_BULLET_WORDS, f"slide {n}: {text!r}"


def test_every_slide_has_a_visual(prs):
    slides = list(prs.slides)
    divider = divider_index(prs) if any(
        headline_of(sl).strip() == "Backup" for sl in slides) else None
    for n, slide in enumerate(slides, start=1):
        if divider is not None and n - 1 == divider:
            continue  # the divider carries a title and a subtitle only
        visuals = [s for s in slide.shapes if s.name.startswith("visual:")]
        assert visuals, f"slide {n} has no visual"


def test_notes_end_with_takeaway(prs):
    for n, slide in enumerate(prs.slides, start=1):
        lines = [ln for ln in notes_of(slide).splitlines() if ln.strip()]
        assert lines, f"slide {n} has no notes"
        assert lines[-1].startswith("Takeaway:"), f"slide {n}: {lines[-1]!r}"


def test_core_notes_length(prs):
    total = 0
    for n, slide in enumerate(core_slides(prs), start=1):
        count = words(notes_of(slide))
        total += count
        assert MIN_CORE_NOTES_WORDS <= count <= MAX_CORE_NOTES_WORDS, (
            f"slide {n}: {count} words"
        )
    assert total <= MAX_CORE_NOTES_TOTAL, f"core notes total {total} words"


def test_notes_sentence_length(prs):
    for n, slide in enumerate(prs.slides, start=1):
        for sentence in SENTENCE_END.split(notes_of(slide)):
            assert words(sentence) <= MAX_SENTENCE_WORDS, (
                f"slide {n}: {words(sentence)} words: {sentence!r}"
            )


def test_banned_words(prs):
    for n, slide in enumerate(prs.slides, start=1):
        lowered = all_text(slide).lower()
        for word in BANNED:
            assert word not in lowered, f"slide {n} says {word!r}"


def test_no_secret_patterns(prs):
    for n, slide in enumerate(prs.slides, start=1):
        text = all_text(slide)
        for pattern in SECRET_PATTERNS:
            assert not pattern.search(text), f"slide {n} matches {pattern.pattern!r}"


def test_shapes_inside_slide(prs):
    for n, slide in enumerate(prs.slides, start=1):
        for shape in walk(slide.shapes):
            left, top = Emu(shape.left).inches, Emu(shape.top).inches
            right = left + Emu(shape.width).inches
            bottom = top + Emu(shape.height).inches
            where = f"slide {n}: {shape.name} ({left:.2f},{top:.2f})-({right:.2f},{bottom:.2f})"
            assert left >= -TOLERANCE_IN and top >= -TOLERANCE_IN, where
            assert right <= SLIDE_W_IN + TOLERANCE_IN, where
            assert bottom <= SLIDE_H_IN + TOLERANCE_IN, where


def test_pictures_sharp(prs):
    pictures = 0
    for n, slide in enumerate(prs.slides, start=1):
        for shape in walk(slide.shapes):
            if shape.shape_type != MSO_SHAPE_TYPE.PICTURE:
                continue
            pictures += 1
            px_wide = shape.image.size[0]
            inches = Emu(shape.width).inches
            assert px_wide / inches >= MIN_PX_PER_INCH, (
                f"slide {n}: {shape.name} shows {px_wide / inches:.0f} px per inch"
            )
    assert pictures > 0


def test_backup_screenshots_are_not_over_enlarged(prs):
    """A crop shown too big has blurry text; one shown too small has text too small to read."""
    for n, slide in enumerate(backup_slides(prs), start=1):
        for shape in walk(slide.shapes):
            if shape.shape_type != MSO_SHAPE_TYPE.PICTURE:
                continue
            ppi = shape.image.size[0] / Emu(shape.width).inches
            assert MIN_PX_PER_INCH <= ppi <= MAX_BACKUP_PX_PER_INCH, (
                f"B{n}: {shape.name} shows {ppi:.0f} px per inch"
            )


def current_stop(slide):
    """The journey stop drawn navy, or None. Fails if more than one is."""
    groups = named(slide.shapes, "journey")
    assert len(groups) == 1
    filled = []
    for shape in groups[0].shapes:
        if shape.name.startswith("journey:step") and shape.fill.type == MSO_FILL.SOLID:
            assert str(shape.fill.fore_color.rgb) == COLORS["navy"]
            filled.append(int(shape.name.removeprefix("journey:step")))
    assert len(filled) == 1, f"expected one current stop, got {filled}"
    return filled[0]


def test_journey_bar_on_stops(prs):
    for n, slide in enumerate(core_slides(prs), start=1):
        if 8 <= n <= 15:
            assert current_stop(slide) == n - 7, f"slide {n}"
        else:
            assert not named(slide.shapes, "journey"), f"slide {n} carries a journey bar"


def test_act_labels(prs):
    expected = {1: "Why", 2: "Why", 3: "Why", 4: "Why", 5: "How it works", 6: "How it works",
                17: "Why it matters", 18: "Why it matters", 19: "Why it matters",
                20: "Why it matters"}
    for n in range(7, 17):
        expected[n] = "Follow one event"
    for n, slide in enumerate(core_slides(prs), start=1):
        labels = named(slide.shapes, "act")
        if n == 1 and not labels:
            continue  # the title slide may omit the label
        assert len(labels) == 1, f"slide {n}"
        assert labels[0].text_frame.text == expected[n], f"slide {n}"


def test_slide_numbers(prs):
    for n, slide in enumerate(core_slides(prs), start=1):
        shapes = named(slide.shapes, "number")
        assert len(shapes) == 1 and shapes[0].text_frame.text == str(n)


# ----------------------------------------------------------------- the backup slides


def test_divider_follows_the_core_slides(prs):
    assert divider_index(prs) == CORE_COUNT
    divider = list(prs.slides)[CORE_COUNT]
    subtitle = named(divider.shapes, "subtitle")
    assert len(subtitle) == 1
    assert subtitle[0].text_frame.text == "Detail for questions"
    assert not named(divider.shapes, "number")
    assert not named(divider.shapes, "bullets")


def test_backup_count(prs):
    assert len(backup_slides(prs)) == BACKUP_COUNT


def test_backup_notes_length(prs):
    for n, slide in enumerate(backup_slides(prs), start=1):
        count = words(notes_of(slide))
        assert MIN_BACKUP_NOTES_WORDS <= count <= MAX_BACKUP_NOTES_WORDS, (
            f"B{n}: {count} words"
        )


def test_backup_numbers(prs):
    numbers = []
    for slide in backup_slides(prs):
        shapes = named(slide.shapes, "number")
        assert len(shapes) == 1
        numbers.append(shapes[0].text_frame.text)
    assert numbers == [f"B{n}" for n in range(1, BACKUP_COUNT + 1)]


def test_backup_act_labels(prs):
    for n, slide in enumerate(backup_slides(prs), start=1):
        labels = named(slide.shapes, "act")
        assert len(labels) == 1, f"B{n}"
        expected = (f"Backup · supports slide {BACKUP_SUPPORTS[n]}"
                    if n in BACKUP_SUPPORTS else "Backup")
        assert labels[0].text_frame.text == expected, f"B{n}"


def test_backup_text_is_never_tiny(prs):
    for n, slide in enumerate(backup_slides(prs), start=1):
        for shape in walk(slide.shapes):
            frames = []
            if shape.has_text_frame:
                frames.append(shape.text_frame)
            if getattr(shape, "has_table", False) and shape.has_table:
                frames.extend(c.text_frame for r in shape.table.rows for c in r.cells)
            for frame in frames:
                for para in frame.paragraphs:
                    for run in para.runs:
                        if not run.text.strip() or run.font.size is None:
                            continue
                        floor = MIN_BODY_PT if shape.name == "bullets" else MIN_SMALL_PT
                        assert run.font.size.pt >= floor, (
                            f"B{n}: {shape.name} {run.text!r} is {run.font.size.pt} pt"
                        )


def test_backup_slides_sit_in_the_order_of_the_slides_they_support(prs):
    heads = [headline_of(s) for s in backup_slides(prs)]
    assert heads[0] == "The design rules, and why each one exists"
    # B11 is the glossary. B12 to B15 were added after it, so older numbers did not move.
    assert heads[10] == "Glossary"
    assert "supports" not in named(backup_slides(prs)[10].shapes, "act")[0].text_frame.text
    assert heads[11:] == ["A log from another host keeps its host name",
                          "In the SIEM, each event names its own host",
                          "Once a loss is accepted, the red tiles turn green",
                          "One command accepts the loss, and leaves a record"]


def test_the_followed_event_keeps_one_identity(prs):
    """The stream and the number are the same wherever the deck shows them."""
    core = core_slides(prs)
    for n in (9, 10, 14, 15):
        assert "1685" in all_text(core[n - 1]), f"slide {n} misses the event number"
    assert "121bed284fe32dbb" in all_text(core[8])


def test_the_loss_run_adds_up(prs):
    text = all_text(core_slides(prs)[15])
    for expected in ("5001", "4894", "107"):
        assert expected in text
    assert 4894 + 107 == 5001


def test_the_accepted_loss_adds_up(prs):
    """B15's four audit rows are the 523 open gap events that B14 shows being cleared."""
    tiles = backup_by_headline(prs, "Once a loss is accepted, the red tiles turn green")
    record = backup_by_headline(prs, "One command accepts the loss, and leaves a record")
    assert "523" in all_text(tiles)
    assert "523" in all_text(record)
    assert "accepted 511 events of stream 3033f78a1782aae8 as lost" in all_text(record)
    assert 511 + 4 + 4 + 4 == 523


def test_no_home_network_addresses(prs):
    """Lab addresses on the one-way link are fine; a home network address is not."""
    for n, slide in enumerate(prs.slides, start=1):
        assert "192.168." not in all_text(slide), f"slide {n} shows a home network address"
