#!/usr/bin/env bash
# Sequential GCS uploader for Cymbal Demoverse 2026 use-case catalog.
# Uploads one file at a time to avoid parallel OpenSSL PEM races in gcloud storage.
#
# Usage:
#   source config/env
#   ./scripts/sync_to_gcs.sh [USE_CASE_ID]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUCKET="${CYMBAL_GCS_BUCKET:?Set CYMBAL_GCS_BUCKET (e.g. gs://your-bucket) first}"
TARGET_UC="${1:-}"

if [[ -n "$TARGET_UC" ]]; then
  SEARCH_ROOT="$REPO_ROOT/catalog/use_cases/$TARGET_UC"
else
  SEARCH_ROOT="$REPO_ROOT/catalog/use_cases"
fi

if [[ ! -d "$SEARCH_ROOT" ]]; then
  echo "ERROR: directory not found: $SEARCH_ROOT" >&2
  exit 1
fi

mapfile -t FILES < <(find "$SEARCH_ROOT" -type f | sort)
TOTAL="${#FILES[@]}"
echo "Uploading $TOTAL files sequentially to $BUCKET/use_cases/ ..."

COUNT=0
for f in "${FILES[@]}"; do
  REL="${f#"$REPO_ROOT/catalog/use_cases/"}"
  gcloud storage cp "$f" "$BUCKET/use_cases/$REL" >/dev/null
  COUNT=$((COUNT + 1))
  if (( COUNT % 25 == 0 || COUNT == TOTAL )); then
    echo "  uploaded $COUNT/$TOTAL ($REL)"
  fi
done
echo "Done."
