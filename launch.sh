#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
source .venv/bin/activate
keys="$HOME/.config/mailevidence/keys.env"
if [[ -f "$keys" ]]; then
  if [[ ! -O "$keys" || -L "$keys" || "$(stat -c '%a' "$keys")" != 600 ]]; then
    echo 'Check ownership and mode 600 on your private keys.env.' >&2
    exit 1
  fi
  source "$keys"
fi
exec .venv/bin/python -m mailevidence serve "$@"
