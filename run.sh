#!/bin/sh
if command -v python3 >/dev/null 2>&1; then
    python3 "$(dirname "$0")/des.py" "$@"
else
    python "$(dirname "$0")/des.py" "$@"
fi
