"""Slide skeleton and building blocks. Every shape gets a name, so tests can find it."""
import re
from pathlib import Path

from lxml import etree
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

from deck.theme import (
    ACT_BOX,
    BULLETS_BOX,
    COLORS,
    FONT,
    FONT_SEMIBOLD,
    HEADLINE_BOX,
    JOURNEY_BOX,
    MONO,
    NUMBER_BOX,
    RULE_Y_IN,
    SLIDE_H_IN,
    SLIDE_W_IN,
    TERMINAL_BG,
    TERMINAL_FG,
    TERMINAL_OK,
    TERMINAL_TITLE,
    Box,
)

MAX_BULLETS = 5
MAX_BULLET_WORDS = 9
CAPTION_H_IN = 0.32
# OK, PASS or TRACE OK as a whole token: then a space, a colon or the line end.
OK_LINE = re.compile(r"(?:OK|PASS|TRACE OK)(?:[ :]|$)")
JOURNEY_STEPS = [
    "Collect", "Number", "Frame", "Send",
    "Tap", "Capture", "Rebuild", "Deliver",
]


def _rgb(hex_color: str) -> RGBColor:
    return RGBColor.from_string(hex_color)


def _style_run(run, size: float, color: str, font: str = FONT, bold: bool = False) -> None:
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = _rgb(color)


def _textbox(slide, box: Box, name: str, margins: float = 0.05):
    shape = slide.shapes.add_textbox(
        Inches(box.left), Inches(box.top), Inches(box.width), Inches(box.height)
    )
    shape.name = name
    frame = shape.text_frame
    frame.word_wrap = True
    margin = Inches(margins)
    frame.margin_left = frame.margin_right = margin
    frame.margin_top = frame.margin_bottom = margin
    return shape


def new_presentation() -> Presentation:
    """A 16:9 presentation. Layout 6 of the default template is blank."""
    prs = Presentation()
    prs.slide_width = Inches(SLIDE_W_IN)
    prs.slide_height = Inches(SLIDE_H_IN)
    return prs


def add_slide(prs, *, headline: str, notes: str, act: str | None = None,
              number: str | None = None):
    """Add a slide with the standard skeleton and speaker notes."""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = _rgb(COLORS["bg"])

    if act is not None:
        shape = _textbox(slide, ACT_BOX, "act")
        shape.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        run = shape.text_frame.paragraphs[0].add_run()
        run.text = act
        _style_run(run, 12, COLORS["muted"], FONT_SEMIBOLD)

    shape = _textbox(slide, HEADLINE_BOX, "headline")
    shape.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    run = shape.text_frame.paragraphs[0].add_run()
    run.text = headline
    _style_run(run, 30, COLORS["navy"], FONT_SEMIBOLD)

    rule = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(HEADLINE_BOX.left), Inches(RULE_Y_IN),
        Inches(1.2), Inches(0.05),
    )
    rule.name = "accent-rule"
    rule.fill.solid()
    rule.fill.fore_color.rgb = _rgb(COLORS["accent"])
    rule.line.fill.background()

    if number is not None:
        shape = _textbox(slide, NUMBER_BOX, "number")
        shape.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        para = shape.text_frame.paragraphs[0]
        para.alignment = PP_ALIGN.RIGHT
        run = para.add_run()
        run.text = number
        _style_run(run, 12, COLORS["muted"])

    slide.notes_slide.notes_text_frame.text = notes
    return slide


def add_bullets(slide, bullets: list[str], box: Box = BULLETS_BOX, size: int = 22) -> None:
    """One paragraph per bullet, each with a colored square marker."""
    if len(bullets) > MAX_BULLETS:
        raise ValueError(f"at most {MAX_BULLETS} bullets, got {len(bullets)}")
    for text in bullets:
        words = len(text.split())
        if words > MAX_BULLET_WORDS:
            raise ValueError(f"bullet over {MAX_BULLET_WORDS} words ({words}): {text!r}")

    shape = _textbox(slide, box, "bullets", margins=0.08)
    frame = shape.text_frame
    for i, text in enumerate(bullets):
        para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        para.space_after = Pt(size * 0.6)
        run = para.add_run()
        run.text = text
        _style_run(run, size, COLORS["ink"])
        _set_square_marker(para, size)


def _set_square_marker(para, size: float) -> None:
    """Give a paragraph a hanging indent and a blue square bullet."""
    p_pr = para._p.get_or_add_pPr()
    indent = int(Pt(size * 1.1))
    p_pr.set("marL", str(indent))
    p_pr.set("indent", str(-indent))
    # Order matters in the schema: buClr, buSzPct, buFont, buChar come after spacing.
    color = etree.SubElement(p_pr, qn("a:buClr"))
    etree.SubElement(color, qn("a:srgbClr"), {"val": COLORS["accent"]})
    etree.SubElement(p_pr, qn("a:buSzPct"), {"val": "70000"})
    etree.SubElement(p_pr, qn("a:buFont"), {"typeface": "Arial"})
    etree.SubElement(p_pr, qn("a:buChar"), {"char": "■"})


def add_image(slide, path: Path, box: Box, caption: str | None = None) -> None:
    """Fit a picture inside box, keeping its aspect, centred, with a 1 pt border.

    A caption sits under the picture, inside the box.
    """
    with Image.open(path) as img:
        px_w, px_h = img.size
    avail_h = box.height - (CAPTION_H_IN if caption else 0)
    scale = min(box.width / px_w, avail_h / px_h)
    w, h = px_w * scale, px_h * scale
    left = box.left + (box.width - w) / 2
    top = box.top + (avail_h - h) / 2
    pic = slide.shapes.add_picture(
        str(path), Inches(left), Inches(top), Inches(w), Inches(h)
    )
    pic.name = "visual:image"
    pic.line.color.rgb = _rgb(COLORS["rule"])
    pic.line.width = Pt(1)
    pic._element.nvPicPr.cNvPr.set("descr", caption or Path(path).stem)

    if caption:
        cap_box = Box(box.left, top + h + 0.02, box.width, CAPTION_H_IN - 0.02)
        shape = _textbox(slide, cap_box, "caption", margins=0.02)
        para = shape.text_frame.paragraphs[0]
        para.alignment = PP_ALIGN.CENTER
        run = para.add_run()
        run.text = caption
        _style_run(run, 12, COLORS["muted"])


def add_terminal(slide, lines: list[str], box: Box, title: str | None = None,
                 size: int = 14) -> None:
    """A dark terminal card. Lines starting OK, PASS or TRACE OK show in green."""
    group = slide.shapes.add_group_shape()
    group.name = "visual:terminal"

    panel = group.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(box.left), Inches(box.top), Inches(box.width), Inches(box.height),
    )
    panel.name = "terminal:panel"
    panel.adjustments[0] = 0.04
    panel.fill.solid()
    panel.fill.fore_color.rgb = _rgb(TERMINAL_BG)
    panel.line.fill.background()

    inset = 0.2
    text_box = group.shapes.add_textbox(
        Inches(box.left + inset), Inches(box.top + inset),
        Inches(box.width - 2 * inset), Inches(box.height - 2 * inset),
    )
    text_box.name = "terminal:text"
    frame = text_box.text_frame
    frame.word_wrap = True
    frame.margin_left = frame.margin_right = frame.margin_top = frame.margin_bottom = 0

    first = True

    def next_para():
        nonlocal first
        para = frame.paragraphs[0] if first else frame.add_paragraph()
        first = False
        return para

    if title:
        para = next_para()
        para.space_after = Pt(6)
        run = para.add_run()
        run.text = title
        _style_run(run, 12, TERMINAL_TITLE, MONO)
    for line in lines:
        para = next_para()
        run = para.add_run()
        run.text = line
        is_ok = OK_LINE.match(line.lstrip()) is not None
        _style_run(run, size, TERMINAL_OK if is_ok else TERMINAL_FG, MONO)


def add_table(slide, header: list[str], rows: list[list[str]], box: Box,
              col_widths: list[float] | None = None,
              highlight_col: int | None = None) -> None:
    """A table with a navy header and banded rows.

    col_widths are relative weights. They are scaled to fill box.width.
    """
    n_cols = len(header)
    weights = col_widths or [1.0] * n_cols
    if len(weights) != n_cols:
        raise ValueError("col_widths must have one entry per column")
    for i, row in enumerate(rows):
        if len(row) != n_cols:
            raise ValueError(f"row {i} has {len(row)} cells, header has {n_cols}")
    n_rows = len(rows) + 1
    frame = slide.shapes.add_table(
        n_rows, n_cols,
        Inches(box.left), Inches(box.top), Inches(box.width), Inches(box.height),
    )
    frame.name = "visual:table"
    table = frame.table
    table.first_row = True
    table.horz_banding = False

    total = sum(weights)
    widths = [int(Inches(box.width) * w / total) for w in weights]
    widths[-1] = int(Inches(box.width)) - sum(widths[:-1])
    for col, width in zip(table.columns, widths):
        col.width = width
    row_h = int(Inches(box.height) / n_rows)
    for row in table.rows:
        row.height = row_h

    def fill_cell(cell, text, fill, color, bold=False):
        cell.fill.solid()
        cell.fill.fore_color.rgb = _rgb(fill)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = cell.margin_right = Inches(0.1)
        cell_frame = cell.text_frame
        cell_frame.word_wrap = True
        run = cell_frame.paragraphs[0].add_run()
        run.text = text
        _style_run(run, 14, color, FONT_SEMIBOLD if bold else FONT)

    for c, text in enumerate(header):
        fill_cell(table.cell(0, c), text, COLORS["navy"], "FFFFFF", bold=True)
    for r, row in enumerate(rows, start=1):
        fill = COLORS["panel"] if r % 2 == 0 else COLORS["bg"]
        for c, text in enumerate(row):
            color = COLORS["accent"] if c == highlight_col else COLORS["ink"]
            fill_cell(table.cell(r, c), text, fill, color, bold=(c == highlight_col))


def add_callout(slide, text: str, box: Box, color: str = "danger") -> None:
    """A rounded label with a colored outline. `color` is a COLORS key or a hex value."""
    outline = COLORS.get(color, color)
    shape = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(box.left), Inches(box.top), Inches(box.width), Inches(box.height),
    )
    shape.name = "callout"
    shape.fill.solid()
    shape.fill.fore_color.rgb = _rgb(COLORS["bg"])
    shape.line.color.rgb = _rgb(outline)
    shape.line.width = Pt(2)
    frame = shape.text_frame
    frame.word_wrap = True
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    frame.margin_left = frame.margin_right = Inches(0.12)
    para = frame.paragraphs[0]
    para.alignment = PP_ALIGN.CENTER
    run = para.add_run()
    run.text = text
    _style_run(run, 14, COLORS["ink"], FONT_SEMIBOLD)


def add_journey_bar(slide, current: int | None) -> None:
    """Eight small numbered steps above the headline. `current` (1 to 8) is filled navy."""
    if current is not None and not 1 <= current <= len(JOURNEY_STEPS):
        raise ValueError("current must be 1 to 8 or None")
    group = slide.shapes.add_group_shape()
    group.name = "journey"
    gap = 0.1
    n = len(JOURNEY_STEPS)
    step_w = (JOURNEY_BOX.width - gap * (n - 1)) / n
    for i, label in enumerate(JOURNEY_STEPS, start=1):
        left = JOURNEY_BOX.left + (i - 1) * (step_w + gap)
        step = group.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(left), Inches(JOURNEY_BOX.top),
            Inches(step_w), Inches(JOURNEY_BOX.height),
        )
        step.name = f"journey:step{i}"
        active = i == current
        if active:
            step.fill.solid()
            step.fill.fore_color.rgb = _rgb(COLORS["navy"])
            step.line.color.rgb = _rgb(COLORS["navy"])
        else:
            step.fill.background()
            step.line.color.rgb = _rgb(COLORS["muted"])
        step.line.width = Pt(1)
        frame = step.text_frame
        frame.word_wrap = False
        frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        frame.margin_left = frame.margin_right = Inches(0.03)
        frame.margin_top = frame.margin_bottom = Inches(0.01)
        para = frame.paragraphs[0]
        para.alignment = PP_ALIGN.CENTER
        run = para.add_run()
        run.text = f"{i} {label}"
        _style_run(run, 12, "FFFFFF" if active else COLORS["muted"],
                   FONT_SEMIBOLD if active else FONT)
