#!/usr/bin/env bash
# Linux/macOS : ./run_all.sh [demo|scenarios|openssl|sizes]
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
.venv/bin/python run_all.py "$@"
