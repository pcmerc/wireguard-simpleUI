#!/usr/bin/env bash
# Prints the newest released version in CHANGELOG.md (the first
# "## [X.Y.Z] - YYYY-MM-DD" heading; "## [Unreleased]" is skipped) and writes
# that section's text to the file named by $1, if given.
set -euo pipefail

changelog=${CHANGELOG:-CHANGELOG.md}
notes=${1:-}

version=$(sed -nE 's/^## \[([0-9]+\.[0-9]+\.[0-9]+)\] - [0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]]*$/\1/p' "$changelog" | head -n 1)
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "no released version found in $changelog" >&2
	exit 1
fi

if [[ -n $notes ]]; then
	# The section body: from the line after the version heading up to the
	# next "## [" heading, without leading and trailing blank lines.
	awk -v v="$version" '
		index($0, "## [" v "] - ") == 1 { on = 1; next }
		on && /^## \[/ { exit }
		on { print }
	' "$changelog" | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}' >"$notes"
fi

echo "$version"
