"""Native-shape diagrams. Each draws into `box` as one group named `visual:<function>`.

Rules every diagram follows:
- Text is 14 pt or larger, in Segoe UI.
- Zone colors fill and outline shapes. Text sits on a soft tint (navy or ink) or on a
  solid zone color that passes 4.5:1 with white. Every pair is in
  `theme.TEXT_PAIRS`.
- Text lives inside a filled shape, or on the white slide with no fill. Never on a
  tinted shape through a separate text box, so the contrast test sees the real fill.
- Child shapes have meaningful names (`block:sender`, `step:3`), so tests can find them.
"""
import math

from lxml import etree
from pptx.enum.dml import MSO_LINE
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

from deck.primitives import _rgb, _style_run
from deck.theme import (
    COLORS,
    DANGER_TINT,
    FONT,
    FONT_SEMIBOLD,
    E1_TINT,
    E2_TINT,
    LINK_DARK,
    LINK_TINT,
    Box,
)

WHITE = "FFFFFF"
NAVY = COLORS["navy"]
INK = COLORS["ink"]
MUTED = COLORS["muted"]
PANEL = COLORS["panel"]
E1 = COLORS["e1"]
E2 = COLORS["e2"]
LINK = COLORS["link"]
DANGER = COLORS["danger"]
LINE_W = 2.0
ARROW_W = 2.5

# A text run: (text, size in pt, color hex, semibold).
Para = tuple[str, float, str, bool]


# ---------------------------------------------------------------- helpers


def _inset(box: Box, d: float = 0.04) -> Box:
    """Shrink a box so thick outlines stay inside the caller's box."""
    return Box(box.left + d, box.top + d, box.width - 2 * d, box.height - 2 * d)


def _scale(box: Box) -> float:
    """1.0 for a visual beside bullets, up to 1.4 for a full-width box."""
    return max(1.0, min(1.4, box.width / 7.3))


def _group(slide, function_name: str):
    group = slide.shapes.add_group_shape()
    group.name = f"visual:{function_name}"
    return group


def _shape(group, kind, name, x, y, w, h, *, fill=None, line=None, line_w=LINE_W,
           dash=False, radius=0.14):
    """An autoshape with a name, no shadow, and an optional fill and outline."""
    shape = group.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.name = name
    shape.shadow.inherit = False
    if fill is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = _rgb(fill)
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = _rgb(line)
        shape.line.width = Pt(line_w)
        if dash:
            shape.line.dash_style = MSO_LINE.DASH
    if kind == MSO_SHAPE.ROUNDED_RECTANGLE:
        shape.adjustments[0] = min(0.5, radius / min(w, h))
    return shape


def _write(shape, paras: list[Para], *, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE,
           margin: float = 0.06, space: float = 0.0) -> None:
    """Fill a shape's text frame, one run per paragraph."""
    frame = shape.text_frame
    frame.word_wrap = True
    frame.vertical_anchor = anchor
    frame.margin_left = frame.margin_right = Inches(margin)
    frame.margin_top = frame.margin_bottom = Inches(min(margin, 0.05))
    for i, (text, size, color, bold) in enumerate(paras):
        para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        para.alignment = align
        if i and space:
            para.space_before = Pt(space)
        run = para.add_run()
        run.text = text
        _style_run(run, size, color, FONT_SEMIBOLD if bold else FONT)


def _label(group, name, x, y, w, h, paras: list[Para], *, align=PP_ALIGN.CENTER,
           anchor=MSO_ANCHOR.MIDDLE, margin: float = 0.03) -> None:
    """Text straight on the white slide: a text box with no fill."""
    shape = group.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    shape.name = name
    _write(shape, paras, align=align, anchor=anchor, margin=margin)


def _arrow(group, name, x1, y1, x2, y2, *, color=INK, width=ARROW_W, dash=False,
           head=True) -> None:
    connector = group.shapes.add_connector(
        MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2)
    )
    connector.name = name
    connector.line.color.rgb = _rgb(color)
    connector.line.width = Pt(width)
    if dash:
        connector.line.dash_style = MSO_LINE.DASH
    if head:
        _add_arrowhead(connector.line)


def _add_arrowhead(line) -> None:
    """Put a triangle head at the end of a line. It must follow dash and join settings."""
    ln = line._get_or_add_ln()
    etree.SubElement(ln, qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"})


def _polyline(group, name, points, *, color, width=ARROW_W, head=False) -> None:
    """An open line through points (inches), as a freeform shape."""
    emu = [(int(Inches(x)), int(Inches(y))) for x, y in points]
    builder = group.shapes.build_freeform(emu[0][0], emu[0][1], scale=1.0)
    builder.add_line_segments(emu[1:], close=False)
    shape = builder.convert_to_shape()
    shape.name = name
    shape.shadow.inherit = False
    shape.fill.background()
    shape.line.color.rgb = _rgb(color)
    shape.line.width = Pt(width)
    if head:
        _add_arrowhead(shape.line)


def _check(group, name, cx, cy, d, color=WHITE) -> None:
    """A check mark drawn as a line, so no font has to supply the glyph."""
    pts = [(cx - 0.27 * d, cy + 0.02 * d), (cx - 0.08 * d, cy + 0.22 * d),
           (cx + 0.28 * d, cy - 0.2 * d)]
    _polyline(group, name, pts, color=color, width=4)


def _pill(group, name, x, y, w, h, text, fill, color, size=14, bold=True) -> None:
    shape = _shape(group, MSO_SHAPE.ROUNDED_RECTANGLE, name, x, y, w, h,
                   fill=fill, radius=h / 2)
    _write(shape, [(text, size, color, bold)], margin=0.04)


def _person(group, name, cx, top, size, color) -> float:
    """A head and shoulders icon. Returns the icon's bottom edge."""
    head_d = 0.5 * size
    _shape(group, MSO_SHAPE.OVAL, f"{name}:head", cx - head_d / 2, top, head_d, head_d,
           fill=color)
    body_h = 0.6 * size
    body_top = top + head_d + 0.05
    body = _shape(group, MSO_SHAPE.ROUND_2_SAME_RECTANGLE, f"{name}:body",
                  cx - size / 2, body_top, size, body_h, fill=color)
    body.adjustments[0] = 0.5
    return body_top + body_h


def _vcenter(box: Box, height: float) -> float:
    return box.top + (box.height - height) / 2




def _block(group, name, x, y, w, h, title, sub=None, *, fill=WHITE, line=MUTED, size=14.0,
           color=NAVY):
    """A rounded box with a bold title and an optional second line."""
    shape = _shape(group, MSO_SHAPE.ROUNDED_RECTANGLE, name, x, y, w, h, fill=fill, line=line,
                   line_w=1.5, radius=0.1)
    paras: list[Para] = [(title, size, color, True)]
    if sub:
        paras.append((sub, 14, INK if color == NAVY else color, False))
    _write(shape, paras, margin=0.05, space=2)
    return shape


# ---------------------------------------------------------------- diagrams


def whole_path(slide, box: Box, steps: bool = False, detail: bool = False) -> None:
    """Enclave 1 on the left, the one-way link in the middle, Enclave 2 on the right.

    With detail=True each enclave shows three parts and a red dashed line shows that no
    path leads back (slide 5). With steps=True, numbered markers 1 to 8 sit under the
    path (slide 20): 1 to 4 under Enclave 1, 5 under the link, 6 to 8 under Enclave 2.
    """
    g = _group(slide, "whole_path")
    b, s = _inset(box), _scale(box)
    pw = 0.37 * b.width
    mid_w = b.width - 2 * pw
    mk, pad = 0.42 * s, 0.2
    extra = (pad + mk) if steps else 0
    panel_h = min(2.5 * s, b.height - extra)
    top = _vcenter(b, panel_h + extra)
    x1, x2 = b.left, b.left + pw + mid_w
    head_h = 0.5 * s

    sides = [
        ("e1", x1, "Enclave 1 (source)", E1_TINT, E1,
         ["Log sources", "Aggregator", "Sender"] if detail else ["Log sources", "Sender"]),
        ("e2", x2, "Enclave 2 (destination)", E2_TINT, E2,
         ["Capture", "Receiver", "SIEM"] if detail else ["Receiver", "SIEM"]),
    ]
    inner_y = top + head_h + 0.1
    inner_h = panel_h - head_h - 0.3
    link_y = inner_y + inner_h * (0.36 if detail else 0.5)
    for key, x, title, tint, outline, parts in sides:
        panel = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"zone:{key}", x, top, pw, panel_h,
                       fill=tint, line=outline)
        _write(panel, [(title, 14 * s, NAVY, True)], anchor=MSO_ANCHOR.TOP, margin=0.08)
        n = len(parts)
        gap = 0.26 if n == 2 else 0.2
        bw = (pw - 0.3 - (n - 1) * gap) / n
        if bw < 1.2:
            # Too narrow for the words side by side: stack the parts instead.
            vgap = 0.08
            bh = (inner_h - (n - 1) * vgap) / n
            for i, part in enumerate(parts):
                _block(g, f"block:{key}:{i + 1}", x + 0.15, inner_y + i * (bh + vgap),
                       pw - 0.3, bh, part, fill=WHITE, line=outline)
            continue
        for i, part in enumerate(parts):
            bx = x + 0.15 + i * (bw + gap)
            _block(g, f"block:{key}:{i + 1}", bx, inner_y, bw, inner_h, part, fill=WHITE,
                   line=outline)
            if i:
                _arrow(g, f"arrow:{key}:{i}", bx - gap + 0.03, inner_y + inner_h / 2,
                       bx - 0.03, inner_y + inner_h / 2, width=2)

    _arrow(g, "arrow:link", x1 + pw + 0.06, link_y, x2 - 0.06, link_y, color=LINK_DARK,
           width=4)
    pill_w, pill_h = min(mid_w - 0.3, 2.3 * s), 0.42 * s
    _pill(g, "link:name", x1 + pw + (mid_w - pill_w) / 2, link_y - pill_h - 0.12, pill_w,
          pill_h, "One-way link", LINK_DARK, WHITE, size=round(14 * s))
    if detail:
        _label(g, "link:parts", x1 + pw + 0.05, link_y + 0.08, mid_w - 0.1, 0.34,
               [("a tap and one fiber strand", 14, INK, False)])
        back_y = inner_y + inner_h * 0.86
        _arrow(g, "arrow:no-return", x2 - 0.06, back_y, x1 + pw + 0.06, back_y,
               color=DANGER, width=2, dash=True, head=False)
        _pill(g, "link:no-return", x1 + pw + (mid_w - pill_w) / 2, back_y - pill_h / 2,
              pill_w, pill_h, "No path back", DANGER, WHITE, size=round(14 * s))
    else:
        _label(g, "link:parts", x1 + pw + 0.05, link_y + 0.1, mid_w - 0.1, 0.62,
               [("nothing comes back", 14, INK, False)], anchor=MSO_ANCHOR.TOP)

    if steps:
        my = top + panel_h + pad
        spots = {n: x1 + pw * (0.14 + 0.24 * (n - 1)) for n in (1, 2, 3, 4)}
        spots[5] = x1 + pw + mid_w / 2
        spots.update({n: x2 + pw * (0.2 + 0.3 * (n - 6)) for n in (6, 7, 8)})
        for n, cx in spots.items():
            marker = _shape(g, MSO_SHAPE.OVAL, f"step:{n}", cx - mk / 2, my, mk, mk, fill=NAVY)
            _write(marker, [(str(n), 14, WHITE, True)], margin=0)


def ack_vs_oneway(slide, box: Box) -> None:
    """Two rows: a normal log tool gets an answer back; a one-way link never does."""
    g = _group(slide, "ack_vs_oneway")
    b = _inset(box)
    row_h = min(1.9, (b.height - 0.4) / 2)
    top = _vcenter(b, 2 * row_h + 0.4)
    bw = min(1.9, 0.26 * b.width)
    bh = 0.8
    rows = [
        ("ack", "Most log tools", "got it", E2, False),
        ("oneway", "A one-way link", "no answer, ever", DANGER, True),
    ]
    for i, (key, title, back, back_color, dashed) in enumerate(rows):
        y = top + i * (row_h + 0.4)
        _label(g, f"{key}:title", b.left, y, b.width, 0.36, [(title, 16, NAVY, True)],
               align=PP_ALIGN.LEFT)
        by = y + 0.5 + (row_h - 0.5 - bh) / 2
        _block(g, f"{key}:sender", b.left, by, bw, bh, "Sender", fill=E1_TINT, line=E1)
        rx = b.left + b.width - bw
        _block(g, f"{key}:receiver", rx, by, bw, bh, "Receiver", fill=E2_TINT, line=E2)
        ax1, ax2 = b.left + bw + 0.08, rx - 0.08
        _arrow(g, f"{key}:logs", ax1, by + 0.22, ax2, by + 0.22, width=3)
        _arrow(g, f"{key}:answer", ax2, by + bh - 0.14, ax1, by + bh - 0.14, color=back_color,
               width=2.5, dash=dashed, head=not dashed)
        pill_w = min(ax2 - ax1 - 0.3, 2.3)
        _pill(g, f"{key}:answer-label", (ax1 + ax2 - pill_w) / 2, by + bh - 0.14 - 0.2, pill_w,
              0.4, back, back_color, WHITE)
        _label(g, f"{key}:logs-label", ax1, by - 0.2, ax2 - ax1, 0.34,
               [("logs", 14, INK, False)])


def two_outcomes(slide, box: Box) -> None:
    """Every event sent ends one of two ways. Silently missing is not one of them."""
    g = _group(slide, "two_outcomes")
    b = _inset(box)
    src_w = min(2.2, 0.3 * b.width)
    out_w = min(4.0, 0.5 * b.width)
    out_h, gap = 1.0, 0.35
    stack = 3 * out_h + 2 * gap
    top = _vcenter(b, stack)
    ox = b.left + b.width - out_w
    src_y = top + out_h + gap / 2 - 0.6
    _block(g, "source", b.left, src_y, src_w, 1.2, "Every event sent", "gets a number",
           fill=NAVY, line=NAVY, size=16, color=WHITE)
    outs = [
        ("delivered", "Delivered intact", "checked, then sent to the SIEM", E2, WHITE, False),
        ("lost", "Reported lost, by number", "so it can be sent again", LINK_DARK, WHITE,
         False),
        ("silent", "Silently missing", "never", DANGER_TINT, NAVY, True),
    ]
    for i, (key, title, sub, fill, color, never) in enumerate(outs):
        y = top + i * (out_h + gap)
        shape = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"outcome:{key}", ox, y, out_w, out_h,
                       fill=fill, line=DANGER if never else fill, dash=never, radius=0.12)
        _write(shape, [(title, 16, color, True), (sub, 14, color, False)], space=2)
        if not never:
            _arrow(g, f"arrow:{key}", b.left + src_w + 0.06, src_y + 0.6, ox - 0.06,
                   y + out_h / 2, width=2.5)


def columns(slide, box: Box, cols: list[tuple[str, str, list[str]]]) -> None:
    """Side-by-side cards. Each is (title, kind, lines); kind is e1, e2, link or plain."""
    if not cols:
        raise ValueError("columns needs at least one column")
    g = _group(slide, "columns")
    b = _inset(box)
    styles = {"e1": (E1, E1_TINT), "e2": (E2, E2_TINT), "link": (LINK_DARK, LINK_TINT),
              "plain": (NAVY, PANEL)}
    gap = 0.2
    w = (b.width - (len(cols) - 1) * gap) / len(cols)
    head_h = 0.6
    rows = max(len(lines) for _, _, lines in cols)
    body_h = min(b.height - head_h, 0.3 + rows * 0.62)
    top = _vcenter(b, head_h + body_h)
    for i, (title, kind, lines) in enumerate(cols, start=1):
        solid, tint = styles[kind]
        x = b.left + (i - 1) * (w + gap)
        head = _shape(g, MSO_SHAPE.RECTANGLE, f"col:{i}:head", x, top, w, head_h, fill=solid)
        _write(head, [(title, 16, WHITE, True)], margin=0.08)
        body = _shape(g, MSO_SHAPE.RECTANGLE, f"col:{i}:body", x, top + head_h, w, body_h,
                      fill=tint)
        _write(body, [(line, 14, INK, False) for line in lines], align=PP_ALIGN.LEFT,
               anchor=MSO_ANCHOR.TOP, margin=0.14, space=7)
        body.text_frame.margin_top = Inches(0.14)


def sequence_strip(slide, box: Box, numbers: list[int], missing: list[int],
                   verdict: str) -> None:
    """A row of numbered events. A missing one is red and dashed; a heartbeat names the last.

    This is an illustration of the idea, and the picture says so.
    """
    g = _group(slide, "sequence_strip")
    b = _inset(box)
    n = len(numbers)
    gap = 0.14
    cell_w = min(1.5, (b.width - (n - 1) * gap) / n)
    cell_h = 0.9
    row_w = n * cell_w + (n - 1) * gap
    stack = 0.4 + cell_h + 0.3 + 0.5 + 0.3 + 0.8
    top = _vcenter(b, stack)
    x0 = b.left + (b.width - row_w) / 2
    _label(g, "strip:title", b.left, top, b.width, 0.36,
           [("What the receiver sees (an illustration)", 14, INK, False)])
    y = top + 0.4
    for i, num in enumerate(numbers):
        lost = num in missing
        cell = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"seq:{num}", x0 + i * (cell_w + gap), y,
                      cell_w, cell_h, fill=DANGER_TINT if lost else E2_TINT,
                      line=DANGER if lost else E2, dash=lost, radius=0.1)
        _write(cell, [(str(num), 16, NAVY, True),
                      ("missing" if lost else "arrived", 14, NAVY, False)], margin=0.03)
    hb_y = y + cell_h + 0.3
    hb_w = min(row_w, 5.2)
    _pill(g, "heartbeat", b.left + (b.width - hb_w) / 2, hb_y, hb_w, 0.5,
          f"Heartbeat, every second: last sent = {numbers[-1]}", NAVY, WHITE)
    v_w = min(b.width, 6.4)
    shape = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, "verdict", b.left + (b.width - v_w) / 2,
                   hb_y + 0.8, v_w, 0.8, fill=DANGER_TINT, line=DANGER, radius=0.1)
    _write(shape, [(verdict, 14, NAVY, True)], margin=0.1)


def frame_layout(slide, box: Box, fields: list[tuple[str, str, str, float]]) -> None:
    """One packet as a strip of fields. Each field is (name, value, kind, weight).

    kind is "head" (blue tint), "check" (amber tint) or "data" (grey panel).
    """
    if not fields:
        raise ValueError("frame_layout needs at least one field")
    g = _group(slide, "frame_layout")
    b = _inset(box)
    fills = {"head": (E1_TINT, E1), "check": (LINK_TINT, LINK), "data": (PANEL, MUTED)}
    narrow = b.width < 10
    per_row = math.ceil(len(fields) / 2) if narrow else len(fields)
    rows = [fields[i:i + per_row] for i in range(0, len(fields), per_row)]
    cell_h, row_gap, legend_h = 1.05, 0.2, 0.4
    stack = len(rows) * cell_h + (len(rows) - 1) * row_gap + 0.2 + legend_h
    top = _vcenter(b, stack)
    idx = 0
    for r, row in enumerate(rows):
        total = sum(f[3] for f in row)
        x = b.left
        y = top + r * (cell_h + row_gap)
        for name, value, kind, weight in row:
            idx += 1
            w = b.width * weight / total
            fill, outline = fills[kind]
            cell = _shape(g, MSO_SHAPE.RECTANGLE, f"field:{idx}", x, y, w, cell_h, fill=fill,
                          line=outline, line_w=1.25)
            _write(cell, [(name, 14, NAVY, True), (value, 14, INK, False)], margin=0.04,
                   space=3)
            x += w
    ly = top + stack - legend_h
    legend = [("Header: says which event this is", E1_TINT, E1),
              ("Checks: prove nothing changed", LINK_TINT, LINK),
              ("The log event itself", PANEL, MUTED)]
    lw = b.width / 3
    for i, (text, fill, outline) in enumerate(legend):
        key = _shape(g, MSO_SHAPE.RECTANGLE, f"legend:{i + 1}", b.left + i * lw + 0.05, ly,
                     lw - 0.1, legend_h, fill=fill, line=outline, line_w=1.0)
        _write(key, [(text, 14, INK, False)], margin=0.04)


def tap_detail(slide, box: Box) -> None:
    """The sender's packets go to an address where nothing listens. The tap copies them
    onto one fiber strand that only carries light toward Enclave 2."""
    g = _group(slide, "tap_detail")
    b = _inset(box)
    bw = min(2.3, 0.3 * b.width)
    bh = 1.0
    gap_y = 1.15
    top = _vcenter(b, 2 * bh + gap_y)
    xs = [b.left, b.left + (b.width - bw) / 2, b.left + b.width - bw]
    _block(g, "sender", xs[0], top, bw, bh, "Sender", "Enclave 1", fill=E1_TINT, line=E1)
    _block(g, "tap", xs[1], top, bw, bh, "Network tap", "copies every packet",
           fill=LINK_TINT, line=LINK)
    _block(g, "blackhole", xs[2], top, bw, bh, "Dead-end address", "nothing listens",
           fill=PANEL, line=MUTED)
    mid = top + bh / 2
    _arrow(g, "arrow:to-tap", xs[0] + bw + 0.06, mid, xs[1] - 0.06, mid, width=3)
    _arrow(g, "arrow:to-blackhole", xs[1] + bw + 0.06, mid, xs[2] - 0.06, mid, color=MUTED,
           width=2, dash=True)
    cx = xs[1] + bw / 2
    _arrow(g, "arrow:strand", cx, top + bh + 0.06, cx, top + bh + gap_y - 0.06,
           color=LINK_DARK, width=4)
    _block(g, "capture", xs[1], top + bh + gap_y, bw, bh, "Capture port", "Enclave 2",
           fill=E2_TINT, line=E2)
    lw = xs[1] - b.left - 0.15
    _label(g, "strand:label", b.left, top + bh + 0.12, lw, gap_y - 0.24,
           [("One fiber strand.", 14, NAVY, True), ("Light travels one way.", 14, INK, False)],
           align=PP_ALIGN.RIGHT)
    rx = cx + 0.2
    _pill(g, "strand:no-return", rx, top + bh + gap_y / 2 - 0.21, min(2.6, b.left + b.width - rx),
          0.42, "No strand leads back", DANGER, WHITE)


def host_path(slide, box: Box) -> None:
    """A log from another host, hop by hop, with the same host name under every hop.

    Two rows of four places. The first row is the way to the log server. The second row
    crosses the one-way link, which takes the second place, between the sender and receiver.
    """
    g = _group(slide, "host_path")
    b = _inset(box)
    wide = b.width >= 10
    cols = 4
    gap = min(0.55, max(0.3, 0.05 * b.width))
    card_w = (b.width - (cols - 1) * gap) / cols
    label_h, row_gap, banner_h = 0.3, 0.5, 0.55
    card_h = min(1.4, (b.height - 2 * label_h - row_gap - 0.15 - banner_h) / 2)
    top = _vcenter(b, 2 * label_h + 2 * card_h + row_gap + 0.15 + banner_h)
    y1 = top + label_h
    y2 = y1 + card_h + row_gap
    xs = [b.left + i * (card_w + gap) for i in range(cols)]

    # (title, second line, x, y, tint, outline, host tag fill, host tag text color)
    hops = [
        ("Source host", "homepc or wd2l-recv", xs[0], y1, E1_TINT, E1, E1, WHITE),
        ("Forwarder", "on that host", xs[1], y1, E1_TINT, E1, WHITE, NAVY),
        ("Log aggregator", "e.g. Cribl", xs[2], y1, E1_TINT, E1, WHITE, NAVY),
        ("rsyslog", "wd2l-logsrv, TCP 601", xs[3], y1, E1_TINT, E1, WHITE, NAVY),
        ("wd2l sender", "numbers the event", xs[0], y2, E1_TINT, E1, WHITE, NAVY),
        ("wd2l receiver", "checks the event", xs[2], y2, E2_TINT, E2, WHITE, NAVY),
        ("SIEM", "index enclave1", xs[3], y2, E2_TINT, E2, E2, WHITE),
    ]
    pill_h = 0.38
    for i, (title, sub, x, y, tint, outline, tag, tag_color) in enumerate(hops, start=1):
        card = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"hop:{i}", x, y, card_w, card_h,
                      fill=tint, line=outline, line_w=1.5, radius=0.1)
        _write(card, [(title, 18 if wide else 14, NAVY, True),
                      (sub, 16 if wide else 14, INK, False)],
               anchor=MSO_ANCHOR.TOP, margin=0.05)
        _pill(g, f"host:{i}", x + 0.07, y + card_h - pill_h - 0.1, card_w - 0.14, pill_h,
              "host=homepc", tag, tag_color)

    mid1, mid2 = y1 + card_h / 2, y2 + card_h / 2
    for i in (0, 1, 2):
        _arrow(g, f"arrow:{i + 1}", xs[i] + card_w + 0.04, mid1, xs[i + 1] - 0.04, mid1)
    # Down from rsyslog, back to the left, and into the sender.
    turn = y1 + card_h + row_gap / 2
    _polyline(g, "arrow:4", [(xs[3] + card_w / 2, y1 + card_h + 0.04),
                             (xs[3] + card_w / 2, turn), (xs[0] + card_w / 2, turn),
                             (xs[0] + card_w / 2, y2 - 0.04)], color=INK, head=True)
    start, end = xs[0] + card_w + 0.06, xs[2] - 0.06
    _arrow(g, "arrow:link", start, mid2, end, mid2, color=LINK_DARK, width=4)
    link_w = min(end - start - 0.2, 2.3)
    _pill(g, "link:name", (start + end - link_w) / 2, mid2 - 0.54, link_w, 0.42,
          "One-way link", LINK_DARK, WHITE)
    _label(g, "link:parts", start, mid2 + 0.08, end - start, 0.34,
           [("nothing comes back", 14, INK, False)])
    _arrow(g, "arrow:6", xs[2] + card_w + 0.04, mid2, xs[3] - 0.04, mid2)

    _label(g, "zone:e1-top", b.left, top, card_w, label_h, [("Enclave 1", 14, NAVY, True)],
           align=PP_ALIGN.LEFT)
    low = y2 + card_h
    _label(g, "zone:e1", xs[0], low, card_w, label_h, [("Enclave 1", 14, NAVY, True)])
    _label(g, "zone:e2", xs[2], low, 2 * card_w + gap, label_h, [("Enclave 2", 14, NAVY, True)])
    banner = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, "banner", b.left, low + label_h + 0.15,
                    b.width, banner_h, fill=E2, radius=0.1)
    _write(banner, [("The SIEM shows the host name set at the source", 16, WHITE, True)],
           margin=0.1)


def checklist(slide, box: Box, items: list[tuple[str, str]], result: str) -> None:
    """Checks the receiver runs, top to bottom, then the result. Each item is (check, meaning)."""
    if not items:
        raise ValueError("checklist needs at least one item")
    g = _group(slide, "checklist")
    b = _inset(box)
    n = len(items)
    res_h = 0.6
    row_h = min(0.85, (b.height - res_h - 0.2) / n)
    top = _vcenter(b, n * row_h + 0.2 + res_h)
    d = min(0.5, row_h - 0.2)
    for i, (check, meaning) in enumerate(items, start=1):
        y = top + (i - 1) * row_h
        _shape(g, MSO_SHAPE.OVAL, f"check:{i}:dot", b.left, y + (row_h - 0.1 - d) / 2, d, d,
               fill=E2)
        _check(g, f"check:{i}:mark", b.left + d / 2, y + (row_h - 0.1) / 2, d)
        row = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"check:{i}", b.left + d + 0.15, y,
                     b.width - d - 0.15, row_h - 0.1, fill=PANEL, radius=0.08)
        _write(row, [(check, 14, NAVY, True), (meaning, 14, INK, False)], align=PP_ALIGN.LEFT,
               margin=0.12)
    shape = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, "result", b.left, top + n * row_h + 0.2,
                   b.width, res_h, fill=E2, radius=0.1)
    _write(shape, [(result, 16, WHITE, True)], margin=0.1)


def journey(slide, box: Box, labels: list[str]) -> None:
    """The eight stops of the worked example, large and numbered, in two rows of four."""
    g = _group(slide, "journey")
    b, s = _inset(box), _scale(box)
    cols = 4
    gap = 0.08 * b.width
    card_w = (b.width - (cols - 1) * gap) / cols
    row_gap = 0.5
    card_h = min(1.6 * s, (b.height - row_gap) / 2)
    top = _vcenter(b, 2 * card_h + row_gap)
    d = 0.6 * s
    pos = {}
    for i, label in enumerate(labels, start=1):
        row, col = divmod(i - 1, cols)
        x = b.left + col * (card_w + gap)
        y = top + row * (card_h + row_gap)
        pos[i] = (x, y)
        tint, outline = (E1_TINT, E1) if i <= 4 else (LINK_TINT, LINK) if i == 5 else (E2_TINT, E2)
        card = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"stop:{i}", x, y, card_w, card_h,
                      fill=tint, line=outline, line_w=1.5)
        _write(card, [(label, 16 * s, NAVY, True)], anchor=MSO_ANCHOR.BOTTOM, margin=0.04)
        card.text_frame.margin_bottom = Inches(0.2 * s)
        num = _shape(g, MSO_SHAPE.OVAL, f"num:{i}", x + card_w / 2 - d / 2, y + 0.18 * s,
                     d, d, fill=NAVY)
        _write(num, [(str(i), 20 * s, WHITE, True)], margin=0)
        if col < cols - 1 and i < len(labels):
            _arrow(g, f"arrow:{i}", x + card_w + 0.05, y + card_h / 2,
                   x + card_w + gap - 0.05, y + card_h / 2)
    if len(labels) > cols:
        # From the end of the first row, down and back to the start of the second.
        x4, y4 = pos[4]
        x5, y5 = pos[5]
        mid_y = y4 + card_h + row_gap / 2
        _polyline(g, "arrow:4", [(x4 + card_w / 2, y4 + card_h + 0.04),
                                 (x4 + card_w / 2, mid_y), (x5 + card_w / 2, mid_y),
                                 (x5 + card_w / 2, y5 - 0.04)], color=INK, head=True)


def staircase(slide, box: Box, steps: list[tuple[str, str, str]], start_with: int = 2) -> None:
    """Rising steps. Each tuple is (plain name, short tag, win).

    Step 1 is at the bottom left. The first `start_with` steps are solid blue ("start
    here"); pass 0 for no highlight. The win text sits right of its step, so keep wins to
    about 60 characters.
    """
    if not steps:
        raise ValueError("staircase needs at least one step")
    g = _group(slide, "staircase")
    b = _inset(box)
    n = len(steps)
    row_h = b.height / max(n, 6)
    step_h = row_h - 0.05
    dx = 0.012 * b.width
    step_w = min(0.4 * b.width, 3.3)
    for i, (name, tag, win) in enumerate(steps, start=1):
        x = b.left + (i - 1) * dx
        y = b.top + b.height - i * row_h + 0.025
        highlight = i <= start_with
        fill, outline = (E1, E1) if highlight else (E1_TINT, E1)
        color = WHITE if highlight else NAVY
        step = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"step:{i}", x, y, step_w, step_h,
                      fill=fill, line=outline, line_w=1.5, radius=0.1)
        _write(step, [(f"{i}  {name}", 14, color, True), (tag, 14, color, False)],
               align=PP_ALIGN.LEFT, margin=0.1)
        step.text_frame.margin_top = step.text_frame.margin_bottom = Inches(0.01)
        win_x = x + step_w + 0.12
        _label(g, f"win:{i}", win_x, y, b.left + b.width - win_x, step_h,
               [(win, 14, INK, False)], align=PP_ALIGN.LEFT, margin=0.02)


def stat_tiles(slide, box: Box, tiles: list[tuple[str, str]]) -> None:
    """Big numbers on light tiles. Each tile is (number, label).

    A wide box puts up to five tiles in one row; a narrow one uses rows of three.
    """
    if not tiles:
        raise ValueError("stat_tiles needs at least one tile")
    g = _group(slide, "stat_tiles")
    b = _inset(box)
    wide = b.width >= 10
    cols = min(5 if wide else 3, len(tiles))
    rows = math.ceil(len(tiles) / cols)
    gap = 0.2
    tile_w = (b.width - (cols - 1) * gap) / cols
    tile_h = min(2.4 if wide else 2.1, (b.height - (rows - 1) * gap) / rows)
    top = _vcenter(b, rows * tile_h + (rows - 1) * gap)
    num_pt = 40 if wide else 32
    for i, (number, label) in enumerate(tiles, start=1):
        row, col = divmod(i - 1, cols)
        x = b.left + col * (tile_w + gap)
        y = top + row * (tile_h + gap)
        tile = _shape(g, MSO_SHAPE.ROUNDED_RECTANGLE, f"tile:{i}", x, y, tile_w, tile_h,
                      fill=PANEL, line=COLORS["rule"], line_w=1.5, radius=0.12)
        # Anchor to the top so every number sits on the same line, whatever the label length.
        _write(tile, [(number, num_pt, NAVY, True), (label, 16, INK, False)], margin=0.1,
               space=4, anchor=MSO_ANCHOR.TOP)
        tile.text_frame.margin_top = Inches(0.14 * tile_h)
        _shape(g, MSO_SHAPE.RECTANGLE, f"tile-bar:{i}", x + 0.12, y + 0.02, tile_w - 0.24,
               0.07, fill=E1)
