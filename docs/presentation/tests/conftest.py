"""Shared fixtures: build the deck once per session, open it per test."""
import sys
from pathlib import Path

import pytest
from pptx import Presentation

# Let tests import `deck` and `build_deck` from docs/presentation.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_deck  # noqa: E402


@pytest.fixture(scope="session")
def deck_path(tmp_path_factory):
    out = tmp_path_factory.mktemp("deck") / "deck.pptx"
    build_deck.main(out)
    return out


@pytest.fixture
def prs(deck_path):
    return Presentation(str(deck_path))
