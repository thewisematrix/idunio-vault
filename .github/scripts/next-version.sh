#!/bin/bash
set -euo pipefail

breaking_subject='^[a-zA-Z]+(\([^)]*\))?!: '
breaking_body='BREAKING[ -]CHANGE: '
types='^(feat|fix|perf|security|deps)(\([^)]*\))?!?: '
stable='^v[0-9]+\.[0-9]+\.[0-9]+$'

previous="$(git tag --merged HEAD --list 'v[0-9]*' --sort=-v:refname | grep -E "$stable" | head -n 1 || true)"

if [ -n "$previous" ]; then
  range="${previous}..HEAD"
else
  range="HEAD"
fi

bump=""
count=0
while IFS= read -r -d $'\x1e' record; do
  record="${record#$'\n'}"
  subject="${record%%$'\x1f'*}"
  body="${record#*$'\x1f'}"
  count=$((count + 1))
  if [[ "$subject" =~ $breaking_subject || "$body" =~ $breaking_body ]]; then
    bump=major
  elif [[ "$bump" == major ]]; then
    continue
  elif [[ "$subject" =~ $types ]]; then
    if [ "${BASH_REMATCH[1]}" = feat ]; then
      bump=minor
    elif [ -z "$bump" ]; then
      bump=patch
    fi
  fi
done < <(git log --format='%s%x1f%b%x1e' "$range")

if [ -z "$previous" ]; then
  if [ "$count" -eq 0 ]; then
    exit 0
  fi
  version=0.1.0
  previous_out=""
else
  if [ -z "$bump" ]; then
    exit 0
  fi
  rest="${previous#v}"
  cur_major="${rest%%.*}"
  rest="${rest#*.}"
  cur_minor="${rest%%.*}"
  cur_patch="${rest#*.}"
  case "$bump" in
    major)
      if [ "$cur_major" -ge 1 ]; then
        version="$((cur_major + 1)).0.0"
      else
        version="0.$((cur_minor + 1)).0"
      fi
      ;;
    minor)
      version="$cur_major.$((cur_minor + 1)).0"
      ;;
    patch)
      version="$cur_major.$cur_minor.$((cur_patch + 1))"
      ;;
  esac
  previous_out="$previous"
fi

channel="${version%.*}"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'version=%s\nprevious=%s\nchannel=%s\n' "$version" "$previous_out" "$channel" >> "$GITHUB_OUTPUT"
else
  printf '%s\n' "$version"
fi
