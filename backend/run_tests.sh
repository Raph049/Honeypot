#!/usr/bin/env bash
set -e
cd /home/raph049/Pictures/honeypot/backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q
