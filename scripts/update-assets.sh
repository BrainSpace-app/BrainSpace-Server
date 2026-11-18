#!/usr/bin/env bash
# The sign-in pages use the app's look: internal/server/assets holds copies of the app's files that
# assets/app.json names, at the app commit it names.
#
#   scripts/update-assets.sh <app-ref>   copy the files at a tag, branch or commit of the app, and record it
#   scripts/update-assets.sh --check     fail when a copy differs from the files at the recorded commit
#
# The app repository is private: gh needs a token that can read it (gh auth login, or GH_TOKEN).
set -euo pipefail

assets="$(cd "$(dirname "$0")/../internal/server/assets" && pwd)"
manifest="$assets/app.json"
repo=$(jq -r .repository "$manifest")

fetch() { # <path> <commit>
  gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/$1?ref=$2"
}

case "${1:-}" in
  "" | -h | --help)
    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
  --check)
    commit=$(jq -r .commit "$manifest")
    status=0
    while IFS=$'\t' read -r name path; do
      if fetch "$path" "$commit" | cmp -s - "$assets/$name"; then
        echo "assets/$name = $repo/$path@$commit"
      else
        echo "::error::assets/$name differs from $repo/$path at $commit: run scripts/update-assets.sh <app-ref>"
        status=1
      fi
    done < <(jq -r '.files | to_entries[] | "\(.key)\t\(.value)"' "$manifest")
    exit $status
    ;;
  *)
    ref=$1
    commit=$(gh api "repos/$repo/commits/$ref" --jq .sha)
    fetched=$(mktemp -d)
    trap 'rm -rf "$fetched"' EXIT
    while IFS=$'\t' read -r name path; do
      fetch "$path" "$commit" > "$fetched/$name"
      echo "$repo/$path@$commit -> internal/server/assets/$name"
    done < <(jq -r '.files | to_entries[] | "\(.key)\t\(.value)"' "$manifest")
    cp "$fetched"/* "$assets/"
    jq --arg ref "$ref" --arg commit "$commit" '.ref = $ref | .commit = $commit' "$manifest" > "$manifest.new"
    mv "$manifest.new" "$manifest"
    ;;
esac
