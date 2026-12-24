#!/usr/bin/env bash
# Rebuild static/css/app.css from templates using the Tailwind standalone CLI.
# Automatically downloads the binary if it's missing.
set -euo pipefail

cd "$(dirname "$0")"

TOOL_PATH="tools/tailwindcss-linux-x64"
URL="https://github.com/tailwindlabs/tailwindcss/releases/download/v4.0.0/tailwindcss-linux-x64"

# Download binary if missing or too small
if [[ ! -f "$TOOL_PATH" ]] || [[ $(stat -c %s "$TOOL_PATH" 2>/dev/null || echo 0) -lt 1000000 ]]; then
    echo "Downloading Tailwind CSS standalone CLI..."
    mkdir -p tools
    curl -L -o "$TOOL_PATH" "$URL"
    chmod +x "$TOOL_PATH"
    echo "Downloaded Tailwind CSS CLI to $TOOL_PATH"
fi

./tools/tailwindcss-linux-x64 \
  --input static/css/input.css \
  --output static/css/app.css \
  --minify

echo "Built static/css/app.css"
