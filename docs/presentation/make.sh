#!/usr/bin/env bash
# Run the deck build steps inside the container.
# Usage: bash docs/presentation/make.sh [--rebuild] images|build|test|all
set -euo pipefail

# Stop Git Bash from rewriting container paths.
export MSYS_NO_PATHCONV=1

cd "$(git rev-parse --show-toplevel)"

IMAGE="wd2l-deck:local"
VAULT_SHOTS="${VAULT_SHOTS:-$HOME/OneDrive/Documents/obsidian/architecture - wiredata-to-log/screenshots/show-and-tell}"

rebuild=0
if [ "${1:-}" = "--rebuild" ]; then
  rebuild=1
  shift
fi
target="${1:-all}"

# Docker on Windows needs Windows-style paths for mounts.
if pwd -W >/dev/null 2>&1; then
  repo_mount="$(pwd -W)"
  vault_mount() { cygpath -w "$1"; }
else
  repo_mount="$(pwd)"
  vault_mount() { printf '%s' "$1"; }
fi

if [ "$rebuild" = 1 ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" docs/presentation
fi

run() {
  docker run --rm "$@"
}

in_container() {
  run -v "$repo_mount":/work -w /work/docs/presentation "$IMAGE" "$@"
}

case "$target" in
  images)
    if [ ! -d "$VAULT_SHOTS" ]; then
      echo "Vault screenshots not found: $VAULT_SHOTS (set VAULT_SHOTS)" >&2
      exit 1
    fi
    run -v "$repo_mount":/work -v "$(vault_mount "$VAULT_SHOTS")":/vault:ro \
      -w /work/docs/presentation "$IMAGE" python prepare_images.py
    ;;
  build)
    in_container python build_deck.py
    ;;
  test)
    in_container python -m pytest -q tests
    ;;
  all)
    in_container python build_deck.py
    in_container python -m pytest -q tests
    ;;
  *)
    echo "Unknown target: $target (use images, build, test or all)" >&2
    exit 2
    ;;
esac
