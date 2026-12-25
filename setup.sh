#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m mailevidence doctor
printf '\nSetup finished. Activate with: source .venv/bin/activate\nLaunch with: python -m mailevidence serve\n'
