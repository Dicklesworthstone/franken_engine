#!/usr/bin/env bash
# Runs every red-team scenario, its harmless twin and the planted controls on
# Node, Bun and FrankenEngine. Recorded replay commands name this path; the
# judging lives in the comparator it shares with FE-CLAIM-011.
# Set FRANKENENGINE_BIN, or pass --binary PATH.
exec python3 "$(dirname "${BASH_SOURCE[0]}")/e2e/red_team_scenarios_smoke.py" --all "$@"
