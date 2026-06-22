#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# Apstra Lab Monitor — one-time installer for Ubuntu Linux
# Run once:  bash install.sh
# Then start the app with:  bash start.sh
# ─────────────────────────────────────────────────────────────
set -e

cd "$(dirname "$0")"

echo "==> Apstra Lab Monitor installer (Ubuntu)"

# 1. Make sure python3 + venv + pip are present.
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import venv" >/dev/null 2>&1; then
  echo "==> Installing python3 / venv / pip (needs sudo password)..."
  sudo apt-get update
  sudo apt-get install -y python3 python3-venv python3-pip
fi

# 2. Create an isolated virtual environment (modern Ubuntu blocks system-wide pip).
if [ ! -d ".venv" ]; then
  echo "==> Creating virtual environment (.venv)..."
  python3 -m venv .venv
fi

# 3. Install Python dependencies into the venv.
echo "==> Installing Python packages..."
./.venv/bin/pip install --upgrade pip -q
./.venv/bin/pip install -r requirements.txt -q

# 4. First-run config: copy the example if no real pods.yaml exists yet.
if [ ! -f "pods.yaml" ]; then
  echo "==> Creating pods.yaml from template..."
  cp pods.yaml.example pods.yaml
  echo "    >>> EDIT pods.yaml with your Apstra POD address + login before starting. <<<"
fi

echo ""
echo "==> Install complete."
echo "    1. Edit your PODs:   nano pods.yaml"
echo "    2. Start the app:    bash start.sh"
echo "    3. Open in browser:  http://localhost:8080"
echo ""
