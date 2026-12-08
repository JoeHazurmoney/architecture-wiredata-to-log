"""Build the deck: the 20 core slides, then the divider and backup slides."""
from pathlib import Path

from deck.backup import build_backup
from deck.core import build_core
from deck.primitives import new_presentation

DEFAULT_OUT = Path(__file__).resolve().parent / "wd2l-show-and-tell.pptx"


def main(out: Path) -> None:
    prs = new_presentation()
    build_core(prs)
    build_backup(prs)
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out))


if __name__ == "__main__":
    main(DEFAULT_OUT)
