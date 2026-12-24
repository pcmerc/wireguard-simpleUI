#!/usr/bin/env bash
# Usage: moving-tags.sh EVENT SHA [VERSION]
#
# Prints which of the image tags that move belong to the images of commit SHA
# now, one "name=true" per line, as the remote has it: "main" if it is the
# newest commit there, "latest" if no version is newer than VERSION, and
# "minor" (X.Y) if none of the same minor version is. An image of a run
# started by hand gets none.
set -euo pipefail

event=$1 sha=$2 version=${3:-}
remote=${REMOTE:-origin}

if [[ $event == workflow_dispatch ]]; then
	exit 0
fi
newest=$(git ls-remote "$remote" refs/heads/main | cut -f 1)
if [[ $newest == "$sha" ]]; then
	echo "main=true"
fi
if [[ -z $version ]]; then
	exit 0
fi
versions=$(git ls-remote --refs --tags "$remote" | sed -nE 's|^.*\trefs/tags/v([0-9]+\.[0-9]+\.[0-9]+)$|\1|p' | sort -V)
if [[ $(tail -n 1 <<<"$versions") == "$version" ]]; then
	echo "latest=true"
fi
same=$(awk -v m="${version%.*}." 'index($0, m) == 1' <<<"$versions")
if [[ $(tail -n 1 <<<"$same") == "$version" ]]; then
	echo "minor=true"
fi
