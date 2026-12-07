#!/usr/bin/env bash
set -euo pipefail

LIST_FILE="list.txt"
GEN_SCRIPT="scripts/pygen.py"
VENV_PY="${VENV_BIN:-/tmp/venv/bin}/python3"
MODEL="${GEMINI_MODEL:-gemini-3.5-flash-lite}"

# Check if a commit already exists today (UTC). Use TZ="Asia/Kolkata" instead if you prefer IST day boundaries.
TODAY_DATE="$(date -u +%F)"
LAST_COMMIT_DATE="$(git log -1 --format=%cs 2>/dev/null || true)"
if [[ -n "$LAST_COMMIT_DATE" && "$LAST_COMMIT_DATE" == "$TODAY_DATE" ]]; then
  echo "Commit already exists for $TODAY_DATE; skipping."
  #exit 0
fi

if [[ -z "${GEMINI_API_KEY:-}" ]]; then
  echo "Error: GEMINI_API_KEY is not set." >&2
  exit 1
fi

if [[ ! -f "$LIST_FILE" ]]; then
  echo "No $LIST_FILE found; skipping."
  exit 0
fi

# Read first non-empty line
FIRST_LINE=""
while IFS= read -r line || [[ -n "$line" ]]; do
  trimmed="${line#"${line%%[![:space:]]*}"}"
  trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
  if [[ -n "$trimmed" ]]; then
    FIRST_LINE="$trimmed"
    break
  fi
done < "$LIST_FILE"

if [[ -z "$FIRST_LINE" ]]; then
  echo "$LIST_FILE is empty; nothing to generate."
  exit 0
fi

TARGET_FILE="${FIRST_LINE%%|*}"
PROMPT="${FIRST_LINE#*|}"

if [[ -z "$TARGET_FILE" || -z "$PROMPT" || "$TARGET_FILE" == "$FIRST_LINE" ]]; then
  echo "Error: malformed line in $LIST_FILE: $FIRST_LINE" >&2
  exit 1
fi

mkdir -p "$(dirname "$TARGET_FILE")"

# Run the Python generator script
"$VENV_PY" "$GEN_SCRIPT" "$PROMPT" -m "$MODEL" -o "$TARGET_FILE"

# 1. Remove the consumed first line from list.txt (your existing step)
tail -n +2 list.txt > list.txt.tmp && mv list.txt.tmp list.txt

# 2. Replenish list.txt by appending 1 unique task above the trailing comma
REPO_DOMAIN="DevOps, SRE, and Linux SysAdmin Python automation"
"$VENV_BIN/python" scripts/next_task.py "$FIRST_LINE" "$REPO_DOMAIN" || true

# Derive commit message starting from word 2 (strip leading "Create " if present)
COMMIT_MSG="$PROMPT"
if [[ "$COMMIT_MSG" == Create\ * ]]; then
  COMMIT_MSG="${COMMIT_MSG#Create }"
fi

export GENERATED_COMMIT_MSG="$COMMIT_MSG"
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'GENERATED_COMMIT_MSG=%s\n' "$COMMIT_MSG" >> "$GITHUB_ENV"
  printf 'SHOULD_COMMIT=1\n' >> "$GITHUB_ENV"
fi

echo "Generated $TARGET_FILE with commit message: $COMMIT_MSG"

