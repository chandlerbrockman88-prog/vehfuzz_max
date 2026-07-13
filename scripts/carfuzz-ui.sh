#!/usr/bin/env bash
# Launch the CarFuzz Streamlit UI. Forwards extra args to `streamlit run`.
set -euo pipefail
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
repo_root="$(cd -- "$here/.." >/dev/null 2>&1 && pwd)"
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"
exec streamlit run "$repo_root/src/carfuzz_ui/app.py" "$@"
