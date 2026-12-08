"""Tests for the cropped screenshots in img/."""
import json
from pathlib import Path

import pytest
from PIL import Image

from prepare_images import prepare

HERE = Path(__file__).resolve().parent.parent
IMG = HERE / "img"
CROPS = json.loads((HERE / "crops.json").read_text(encoding="utf-8"))

MIN_WIDTH_PX = 900
MIN_HEIGHT_PX = 500
INSET_MIN_WIDTH_PX = 600
MAX_FOLDER_BYTES = 15 * 1024 * 1024


def test_crops_are_well_formed():
    outs = [c["out"] for c in CROPS]
    assert len(outs) == len(set(outs)), "duplicate out names in crops.json"
    for c in CROPS:
        assert c["out"].endswith(".png")
        assert c["src"].lower().endswith((".png", ".jpg", ".jpeg"))
        assert c["box"] is None or len(c["box"]) == 4
        assert c["note"].strip(), f"{c['out']} needs a note"


def test_every_crop_has_an_image():
    missing = [c["out"] for c in CROPS if not (IMG / c["out"]).is_file()]
    assert not missing, f"not in img/: {missing}"


def test_no_unused_images():
    listed = {c["out"] for c in CROPS}
    unused = sorted(p.name for p in IMG.glob("*.png") if p.name not in listed)
    assert not unused, f"in img/ but not in crops.json: {unused}"


def test_images_are_sharp_enough():
    # 900 px wide, or 500 px tall: at least 90 px per inch at the size placed.
    # Insets (*-inset.png) are tight crops placed small, so they only need
    # INSET_MIN_WIDTH_PX. They are cut tight to stay readable, not to be big.
    small = []
    for c in CROPS:
        with Image.open(IMG / c["out"]) as im:
            w, h = im.size
        if c["out"].endswith("-inset.png"):
            if w < INSET_MIN_WIDTH_PX:
                small.append((c["out"], w, h))
        elif w < MIN_WIDTH_PX and h < MIN_HEIGHT_PX:
            small.append((c["out"], w, h))
    assert not small, f"too small: {small}"


def test_img_folder_size():
    total = sum(p.stat().st_size for p in IMG.glob("*") if p.is_file())
    assert total < MAX_FOLDER_BYTES, f"img/ is {total} bytes"


def test_prepare_fails_loudly_on_a_missing_source(tmp_path):
    crops = [{"out": "x.png", "src": "nope/missing.png", "box": None, "note": "n"}]
    with pytest.raises(FileNotFoundError, match="nope/missing.png"):
        prepare(tmp_path / "vault", tmp_path / "out", crops)


def test_prepare_crops_to_the_box(tmp_path):
    vault = tmp_path / "vault"
    (vault / "s").mkdir(parents=True)
    Image.new("RGB", (100, 80), "white").save(vault / "s" / "a.png")
    crops = [{"out": "a.png", "src": "s/a.png", "box": [10, 20, 60, 70], "note": "n"}]
    written = prepare(vault, tmp_path / "out", crops)
    assert [p.name for p in written] == ["a.png"]
    with Image.open(written[0]) as im:
        assert im.size == (50, 50)


def test_prepare_paints_blank_rectangles_white_before_cropping(tmp_path):
    vault = tmp_path / "vault"
    (vault / "s").mkdir(parents=True)
    Image.new("RGB", (100, 80), "black").save(vault / "s" / "a.png")
    crops = [{"out": "a.png", "src": "s/a.png", "box": [10, 10, 60, 60], "note": "n",
              "blank": [[30, 10, 70, 30]]}]
    written = prepare(vault, tmp_path / "out", crops)
    with Image.open(written[0]) as im:
        im = im.convert("RGB")
        assert im.size == (50, 50)
        assert im.getpixel((25, 5)) == (255, 255, 255)   # inside the blanked rectangle
        assert im.getpixel((5, 5)) == (0, 0, 0)          # left of it
        assert im.getpixel((25, 40)) == (0, 0, 0)        # below it


def test_prepare_rejects_blank_without_a_box(tmp_path):
    vault = tmp_path / "vault"
    (vault / "s").mkdir(parents=True)
    Image.new("RGB", (100, 80), "white").save(vault / "s" / "a.png")
    crops = [{"out": "a.png", "src": "s/a.png", "box": None, "note": "n",
              "blank": [[0, 0, 10, 10]]}]
    with pytest.raises(ValueError, match="needs a 'box'"):
        prepare(vault, tmp_path / "out", crops)


def test_prepare_rejects_a_blank_outside_the_source(tmp_path):
    vault = tmp_path / "vault"
    (vault / "s").mkdir(parents=True)
    Image.new("RGB", (100, 80), "white").save(vault / "s" / "a.png")
    crops = [{"out": "a.png", "src": "s/a.png", "box": [0, 0, 50, 50], "note": "n",
              "blank": [[0, 0, 200, 10]]}]
    with pytest.raises(ValueError, match="blank"):
        prepare(vault, tmp_path / "out", crops)


def test_prepare_rejects_a_box_outside_the_source(tmp_path):
    vault = tmp_path / "vault"
    (vault / "s").mkdir(parents=True)
    Image.new("RGB", (100, 80), "white").save(vault / "s" / "a.png")
    crops = [{"out": "a.png", "src": "s/a.png", "box": [0, 0, 200, 80], "note": "n"}]
    with pytest.raises(ValueError, match="a.png"):
        prepare(vault, tmp_path / "out", crops)
