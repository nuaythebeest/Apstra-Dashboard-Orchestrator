#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# Apstra Lab Monitor (Multi-POD) — quick-start
# Edit pods.yaml first, then run:  bash run.sh
# ─────────────────────────────────────────────────────────────

export PORT="8080"

pip3 install -r requirements.txt -q

echo ""
echo "  ┌──────────────────────────────────────────────┐"
echo "  │   Apstra Lab Monitor  (8 PODs)               │"
echo "  │   Dashboard → http://localhost:${PORT}          │"
echo "  │   Edit pods.yaml to set your POD credentials │"
echo "  └──────────────────────────────────────────────┘"
echo ""

python3 app.py
