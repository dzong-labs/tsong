#!/usr/bin/env bash
# Runs a cargo command for the Linux target, in a podman container with the
# repository mounted. Tsong runs on Linux, so mutation testing runs there.
#
#   scripts/linux.sh test --workspace --locked
#   scripts/linux.sh mutants --workspace
#
# Named volumes keep the toolchain, the cargo registry and the installed tools
# between runs. The build output stays in the container and goes with it.
#
# Unless given --in-diff, mutants tests only what changed since the branch
# left origin/main, as CI does for a pull request, counting uncommitted edits
# and new files.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd -W 2>/dev/null || pwd)"

# cargo-mutants builds each parallel job in its own copy of the tree, so it
# keeps the build output there; a shared target directory would let the
# jobs overwrite each other's test binaries.
target=(-e CARGO_TARGET_DIR=/target)
if [ "${1:-}" = mutants ]; then
  target=()
  case " $* " in
    *" --in-diff "* | *" --in-diff="*) ;;
    *)
      (
        cd "$repo"
        mkdir -p target
        # A throwaway index lists new files in the diff without staging them.
        export GIT_INDEX_FILE="$PWD/target/mutants.index"
        rm -f target/mutants.index target/mutants.index.lock
        git read-tree HEAD
        git add --intent-to-add .
        git -c core.quotePath=false diff --no-ext-diff --no-color --no-renames \
          --src-prefix=a/ --dst-prefix=b/ --relative --merge-base origin/main \
          -- "*.rs" > target/mutants.diff
      )
      set -- mutants --in-diff target/mutants.diff "${@:2}"
      ;;
  esac
fi

"$(dirname "$0")/podman.sh"
MSYS_NO_PATHCONV=1 exec podman run --rm \
  -v "$repo:/work" \
  -v tsong-cargo:/usr/local/cargo/registry \
  -v tsong-rustup:/usr/local/rustup \
  -v tsong-tools:/tools \
  -e PATH=/tools/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  "${target[@]}" \
  -e RUSTFLAGS="${RUSTFLAGS:--D warnings}" \
  -w /work \
  docker.io/library/rust:1 \
  cargo "$@"
