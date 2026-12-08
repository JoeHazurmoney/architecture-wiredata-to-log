"""Crop the lab screenshots from the vault into img/, as listed in crops.json.

Run in the container through `make.sh images`. The vault's screenshots/
folder is mounted at /vault (override with the VAULT_SHOTS environment
variable). Output goes to img/ beside this file.
"""
import json
import os
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent


def prepare(vault: Path, out_dir: Path, crops: list[dict]) -> list[Path]:
    """Crop each source and save an optimised PNG. Fail if a source is missing."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for crop in crops:
        src = vault / crop["src"]
        if not src.is_file():
            raise FileNotFoundError(f"Source screenshot not found: {crop['src']} (looked at {src})")
        with Image.open(src) as im:
            im.load()
            box = crop["box"]
            if box is None and crop.get("blank"):
                raise ValueError(f"{crop['out']}: 'blank' needs a 'box' (it is only applied with a crop)")
            if box is not None:
                left, top, right, bottom = box
                width, height = im.size
                if not (0 <= left < right <= width and 0 <= top < bottom <= height):
                    raise ValueError(f"{crop['out']}: box {box} is outside the source {width}x{height}")
                # Optional "blank": source rectangles painted white before the crop. Used to
                # hide a pop-up that floats over the text. Never used to
                # change content, and each use is named in the crop's note.
                blanks = crop.get("blank", [])
                if blanks:
                    im = im.convert("RGB")
                    for bl, bt, br, bb in blanks:
                        if not (0 <= bl < br <= width and 0 <= bt < bb <= height):
                            raise ValueError(
                                f"{crop['out']}: blank {[bl, bt, br, bb]} is outside the source "
                                f"{width}x{height}")
                        im.paste((255, 255, 255), (bl, bt, br, bb))
                im = im.crop(tuple(box))
            if im.mode not in ("RGB", "L"):
                im = im.convert("RGB")
            dest = out_dir / crop["out"]
            im.save(dest, format="PNG", optimize=True)
        written.append(dest)
    return written


def main() -> None:
    vault = Path(os.environ.get("VAULT_SHOTS", "/vault"))
    crops = json.loads((HERE / "crops.json").read_text(encoding="utf-8"))
    written = prepare(vault, HERE / "img", crops)
    print(f"Wrote {len(written)} images to {HERE / 'img'}")


if __name__ == "__main__":
    main()
