"""Sizes, colors, fonts and layout boxes for the deck."""
from typing import NamedTuple

SLIDE_W_IN = 13.333
SLIDE_H_IN = 7.5

# Hex values, no leading '#'.
COLORS: dict[str, str] = {
    "navy": "0B1F3A",    # headline ink
    "ink": "1F2937",     # body ink
    "muted": "6B7280",   # captions, labels
    "rule": "E5E7EB",    # thin lines
    "bg": "FFFFFF",      # slide background
    "panel": "F3F6FA",   # light panel
    "accent": "1F5FBF",  # rule under the headline, bullet markers
    "e1": "1F5FBF",      # Enclave 1 (the source side) blue
    "link": "C77700",    # the one-way link amber (fills and outlines only)
    "e2": "1B7F4C",      # Enclave 2 (the destination side) green
    "danger": "C62828",  # loss, faults and "no path back" red
    "ok": "1B7F4C",
}

# Text-safe companions for the amber link color (amber text on white fails).
LINK_TINT = "FDF0DC"   # light amber fill: use navy or ink text on it
LINK_DARK = "9A5B00"   # dark amber fill: use white text on it
# Light tints of the other zone colors, for diagram fills: use navy or ink text on them.
E1_TINT = "E8F0FB"
E2_TINT = "E3F3EA"
DANGER_TINT = "FCE9E9"

# Terminal card colors.
TERMINAL_BG = "111827"
TERMINAL_FG = "E5E7EB"
TERMINAL_OK = "4ADE80"
TERMINAL_TITLE = "9CA3AF"

FONT = "Segoe UI"
FONT_SEMIBOLD = "Segoe UI Semibold"
MONO = "Consolas"


class Box(NamedTuple):
    """A rectangle in inches."""

    left: float
    top: float
    width: float
    height: float


MARGIN_IN = 0.6
CONTENT_W_IN = round(SLIDE_W_IN - 2 * MARGIN_IN, 3)

# Top to bottom: journey strip, act label, headline, rule, content, number.
JOURNEY_BOX = Box(MARGIN_IN, 0.12, CONTENT_W_IN, 0.32)
ACT_BOX = Box(MARGIN_IN, 0.5, 6.0, 0.28)
HEADLINE_BOX = Box(MARGIN_IN, 0.78, CONTENT_W_IN, 1.1)
RULE_Y_IN = 1.92
NUMBER_BOX = Box(SLIDE_W_IN - MARGIN_IN - 1.0, 6.98, 1.0, 0.32)

_CONTENT_TOP = 2.1
_CONTENT_H = 4.75
_BULLETS_W = round(CONTENT_W_IN * 0.4, 3)
FULL_BOX = Box(MARGIN_IN, _CONTENT_TOP, CONTENT_W_IN, _CONTENT_H)
# Bullets take the left 40%, with a small gap before the visual.
BULLETS_BOX = Box(MARGIN_IN, _CONTENT_TOP, round(_BULLETS_W - 0.2, 3), _CONTENT_H)
VISUAL_BOX = Box(
    round(MARGIN_IN + _BULLETS_W, 3),
    _CONTENT_TOP,
    round(CONTENT_W_IN - _BULLETS_W, 3),
    _CONTENT_H,
)

# Every text color on its fill that the primitives use: (name, text, fill).
TEXT_PAIRS: list[tuple[str, str, str]] = [
    ("act label", COLORS["muted"], COLORS["bg"]),
    ("headline", COLORS["navy"], COLORS["bg"]),
    ("slide number", COLORS["muted"], COLORS["bg"]),
    ("bullets", COLORS["ink"], COLORS["bg"]),
    ("caption", COLORS["muted"], COLORS["bg"]),
    ("terminal text", TERMINAL_FG, TERMINAL_BG),
    ("terminal ok line", TERMINAL_OK, TERMINAL_BG),
    ("terminal title", TERMINAL_TITLE, TERMINAL_BG),
    ("table header", "FFFFFF", COLORS["navy"]),
    ("table body", COLORS["ink"], COLORS["bg"]),
    ("table body banded", COLORS["ink"], COLORS["panel"]),
    ("table highlight", COLORS["e1"], COLORS["bg"]),
    ("table highlight banded", COLORS["e1"], COLORS["panel"]),
    ("callout", COLORS["ink"], COLORS["bg"]),
    ("journey current", "FFFFFF", COLORS["navy"]),
    ("journey other", COLORS["muted"], COLORS["bg"]),
    # Zone fills that diagrams put text on .
    ("white on e1", "FFFFFF", COLORS["e1"]),
    ("white on e2", "FFFFFF", COLORS["e2"]),
    ("white on danger", "FFFFFF", COLORS["danger"]),
    ("white on dark amber", "FFFFFF", LINK_DARK),
    ("navy on amber tint", COLORS["navy"], LINK_TINT),
    ("ink on amber tint", COLORS["ink"], LINK_TINT),
    # Soft tints and the light panel that diagrams put text on.
    ("navy on e1 tint", COLORS["navy"], E1_TINT),
    ("ink on e1 tint", COLORS["ink"], E1_TINT),
    ("navy on e2 tint", COLORS["navy"], E2_TINT),
    ("ink on e2 tint", COLORS["ink"], E2_TINT),
    ("navy on danger tint", COLORS["navy"], DANGER_TINT),
    ("navy on panel", COLORS["navy"], COLORS["panel"]),
    ("ink on white", COLORS["ink"], COLORS["bg"]),
    ("navy on white", COLORS["navy"], COLORS["bg"]),
    ("white on navy", "FFFFFF", COLORS["navy"]),
]


def _channel(value: int) -> float:
    c = value / 255
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """WCAG contrast ratio between two hex colors (1.0 to 21.0)."""
    a, b = _luminance(fg_hex), _luminance(bg_hex)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)
