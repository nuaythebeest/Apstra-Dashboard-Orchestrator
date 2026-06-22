#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# Apstra Lab Monitor — start script
# Usage:  bash start.sh
# (Run  bash install.sh  once first.)
# ─────────────────────────────────────────────────────────────
set -e

cd "$(dirname "$0")"

# Auto-install on first run if the venv is missing.
if [ ! -d ".venv" ]; then
  echo "==> First run detected — running installer..."
  bash install.sh
fi

if [ ! -f "pods.yaml" ]; then
  echo "!! pods.yaml not found. Copy the template and edit it:"
  echo "     cp pods.yaml.example pods.yaml && nano pods.yaml"
  exit 1
fi

export PORT="${PORT:-8080}"

echo ""
echo "  ┌──────────────────────────────────────────────┐"
echo "  │   Apstra Lab Monitor                         │"
echo "  │   Dashboard -> http://localhost:${PORT}         │"
echo "  │   Press CTRL+C to stop                       │"
echo "  └──────────────────────────────────────────────┘"
echo ""

exec ./.venv/bin/python app.py
