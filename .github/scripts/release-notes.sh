#!/bin/bash
set -euo pipefail

range="$1"

breaking_subject='^[a-zA-Z]+(\([^)]*\))?!: '
breaking_body='BREAKING[ -]CHANGE: '

bullets() {
  local pattern="$1"
  local subject body
  while IFS= read -r -d $'\x1e' record; do
    record="${record#$'\n'}"
    subject="${record%%$'\x1f'*}"
    body="${record#*$'\x1f'}"
    if [[ "$subject" =~ $breaking_subject || "$body" =~ $breaking_body ]]; then
      continue
    fi
    if [[ "$subject" =~ $pattern ]]; then
      printf -- '- %s\n' "${subject//</&lt;}"
    fi
  done < <(git log --format='%s%x1f%b%x1e' "$range")
}

breaking() {
  local subject body
  while IFS= read -r -d $'\x1e' record; do
    record="${record#$'\n'}"
    subject="${record%%$'\x1f'*}"
    body="${record#*$'\x1f'}"
    if [[ "$subject" =~ $breaking_subject || "$body" =~ $breaking_body ]]; then
      printf -- '- %s\n' "${subject//</&lt;}"
    fi
  done < <(git log --format='%s%x1f%b%x1e' "$range")
}

section() {
  local title="$1"
  shift
  local items
  items="$*"
  if [ -n "$items" ]; then
    printf '### %s\n\n%s\n\n' "$title" "$items"
  fi
}

section "Breaking changes" "$(breaking)"
section "Features" "$(bullets '^feat(\([^)]*\))?!?: ')"
section "Bug fixes and performance" "$(bullets '^(fix|perf)(\([^)]*\))?!?: ')"
section "Security" "$(bullets '^security(\([^)]*\))?!?: ')"
section "Dependencies" "$(bullets '^deps(\([^)]*\))?!?: ')"
