#!/usr/bin/env bash
set -euo pipefail

# Computes the next semantic version from git tags and commit messages since the
# previous `vX.Y.Z` tag using Conventional Commits change scope:
#   - Breaking change (`<type>!:` or `BREAKING CHANGE:` footer) -> major bump
#   - Feature (`feat:` / `feat(scope):`)                        -> minor bump
#   - Any other change (`fix:`, `chore:`, `docs:`, etc.)         -> patch bump
#
# Prints key=value pairs compatible with GitHub Actions `$GITHUB_OUTPUT`.

SEMVER_REGEX='^v([0-9]+)\.([0-9]+)\.([0-9]+)$'

existing_tag="$(git tag --points-at HEAD 'v[0-9]*.[0-9]*.[0-9]*' | grep -E "$SEMVER_REGEX" | sort -V | tail -n1 || true)"
if [[ -n "$existing_tag" ]]; then
  [[ "$existing_tag" =~ $SEMVER_REGEX ]]
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  patch="${BASH_REMATCH[3]}"
  version="${major}.${minor}.${patch}"
  cat <<EOF
tag=${existing_tag}
version=${version}
major=${major}
minor=${minor}
patch=${patch}
bump=none
should_release=false
EOF
  exit 0
fi

last_tag="$(git tag --merged HEAD 'v[0-9]*.[0-9]*.[0-9]*' | grep -E "$SEMVER_REGEX" | sort -V | tail -n1 || true)"

if [[ -n "$last_tag" ]]; then
  [[ "$last_tag" =~ $SEMVER_REGEX ]]
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  patch="${BASH_REMATCH[3]}"
  range="${last_tag}..HEAD"
else
  major=0
  minor=0
  patch=0
  range="HEAD"
fi

subjects="$(git log --format='%s' "$range")"
bodies="$(git log --format='%b' "$range")"

bump="patch"
if grep -Eq '^[a-zA-Z0-9_-]+(\([^)]+\))?!:' <<< "$subjects" || grep -Eq '^BREAKING[ -]CHANGE:' <<< "$bodies"; then
  bump="major"
elif grep -Eq '^feat(\([^)]+\))?:' <<< "$subjects"; then
  bump="minor"
fi

case "$bump" in
  major)
    major=$((major + 1))
    minor=0
    patch=0
    ;;
  minor)
    minor=$((minor + 1))
    patch=0
    ;;
  patch)
    patch=$((patch + 1))
    ;;
esac

version="${major}.${minor}.${patch}"
tag="v${version}"

cat <<EOF
tag=${tag}
version=${version}
major=${major}
minor=${minor}
patch=${patch}
bump=${bump}
should_release=true
EOF
