#!/usr/bin/env sh
cd "$(dirname "$0")" || exit 1

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is not installed or is not in PATH."
  echo "Install Node.js 18 or newer from https://nodejs.org/ then run this script again."
  exit 1
fi

echo "Starting LAN Hub..."
echo "Keep this terminal open while you use LAN Hub."
echo

(
  sleep 2
  if command -v open >/dev/null 2>&1; then
    open "http://localhost:3000" >/dev/null 2>&1 || true
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "http://localhost:3000" >/dev/null 2>&1 || true
  fi
) &

exec node server.js
