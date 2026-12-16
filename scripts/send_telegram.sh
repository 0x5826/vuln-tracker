#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MSG_FILE="${BASE_DIR}/outbox/telegram_msg.txt"
SENT_DIR="${BASE_DIR}/outbox/sent"

if [[ ! -s "$MSG_FILE" ]]; then
  echo "No pending Telegram message."
  exit 0
fi

if [[ -z "${TELEGRAM_TOKEN:-}" || -z "${TELEGRAM_CHAT_ID:-}" ]]; then
  echo "Error: TELEGRAM_TOKEN or TELEGRAM_CHAT_ID is not set." >&2
  exit 1
fi

PAYLOAD="$(python3 -c 'import json, os, sys; print(json.dumps({"chat_id": os.environ["TELEGRAM_CHAT_ID"], "text": open(sys.argv[1], encoding="utf-8").read(), "parse_mode": "Markdown"}))' "$MSG_FILE")"

curl -fsS -X POST "https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" > /dev/null

mkdir -p "$SENT_DIR"
mv "$MSG_FILE" "${SENT_DIR}/$(date +%Y-%m-%d_%H%M%S).txt"
echo "Telegram notification sent."
