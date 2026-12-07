#!/usr/bin/env bash
# Apply the China-specific customisations to a clean SFA checkout.
#
# Usage: apply-patches.sh <path-to-sfa-checkout>
#
# The repository keeps the changes in two forms on purpose:
#
#   scripts/patch.py  - anchored edits to files that already exist upstream
#   overlay/          - files that do not exist upstream at all
#
# Why anchored edits instead of a unified diff
# --------------------------------------------
# A `.patch` file breaks the moment upstream touches any neighbouring line,
# and the failure mode is a half-applied tree that may still compile. patch.py
# instead matches an exact string, asserts it occurs exactly once, and aborts
# the whole run naming the file and the intent. That is a much better signal
# than "hunk #7 failed".
#
# The overlay half is plain file copying and cannot conflict.

set -euo pipefail

SFA_DIR="${1:-}"
if [ -z "$SFA_DIR" ]; then
  echo "usage: $0 <path-to-sfa-checkout>" >&2
  exit 2
fi
if [ ! -d "$SFA_DIR/app/src/main" ]; then
  echo "error: $SFA_DIR does not look like an SFA checkout" >&2
  exit 2
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OVERLAY_DIR="$REPO_DIR/overlay"

echo "==> applying anchored edits"
python3 "$REPO_DIR/scripts/patch.py" "$SFA_DIR"

echo "==> copying overlay from $OVERLAY_DIR"
( cd "$OVERLAY_DIR" && find . -type f -print0 ) | while IFS= read -r -d '' rel; do
  dest="$SFA_DIR/${rel#./}"
  mkdir -p "$(dirname "$dest")"
  cp "$OVERLAY_DIR/${rel#./}" "$dest"
  echo "    $rel"
done

# adapt-libbox-1.14.5.py is no longer needed. It existed only because SFA at
# ae93152 still declared `override fun useProcFS()`, which libbox 1.14.5 had
# dropped. SFA 1.14.4 removed that override upstream, so from SFA_REF 80b0d5b
# (1.14.8) the tree already matches the libbox API and the script has nothing
# to do. Keeping it would abort the build with
#     error: useProcFS override not found in expected form

echo "==> verifying bundled rule-sets"
for f in "$SFA_DIR/app/src/main/assets/geoip-cn.srs" "$SFA_DIR/app/src/main/assets/gfwlist.srs"; do
  if [ ! -s "$f" ]; then
    echo "error: $f missing or empty" >&2
    exit 1
  fi
  # sing-box binary rule-sets start with the ASCII magic "SRS".
  if [ "$(head -c 3 "$f")" != "SRS" ]; then
    echo "error: $f is not a sing-box binary rule-set" >&2
    exit 1
  fi
  echo "    $(basename "$f") $(stat -c %s "$f") bytes, magic OK"
done

echo "==> done"
git -C "$SFA_DIR" status --short
