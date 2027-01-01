#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
repo=softwaresecurityconsultants-llc/Quilldrop
export GH_HOST=github.com GH_PROMPT_DISABLED=1
usage(){
  echo 'Usage: bash scripts/publish-issues.sh [--check|--publish] [--all|QD-26] drafts.md'
  echo 'Default is an offline preview. Review all text for public release.'
}
fail(){ echo "$*" >&2; exit 1; }
mode=preview
choice=
file=
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --check|--publish)
      [[ $mode == preview ]] || fail 'Choose just one mode.'
      mode=${arg#--} ;;
    --all|QD-[0-9]*)
      [[ -z $choice ]] || fail 'Choose one ID or --all.'
      choice=$arg ;;
    -*) fail "Unknown option $arg" ;;
    *) [[ -z $file ]] || fail 'Expected one draft file.'; file=$arg ;;
  esac
done
[[ -f $file ]] || { usage >&2; exit 2; }
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Snapshot every section before any GitHub access. Only generated numbers form paths.
(
  cd "$tmp"
  awk '
    { sub(/\r$/, "") }
    /^## / {
      if (n && !body) exit 1
      if ($0 !~ /^## QD-[0-9][0-9]+ · [^[:space:]]/ || seen[$2]++ || length($0)>248) exit 1
      n++
      print substr($0,4) > "titles"
      body=0
      next
    }
    /^##[[:space:]]|^##$|^\| QD-[0-9]+ \|/ { exit 1 }
    n {
      if (NF) body=1
      if (body) { print >> ("body" n); close("body" n) }
    }
    END { if (!n || !body) exit 1 }
  '
) < "$file" || fail 'Invalid drafts. Use unique “## QD-26 · Title” headings and nonempty bodies. Keep the tracker private.'

if [[ -z $choice ]]; then
  [[ $(wc -l < "$tmp/titles") -eq 1 ]] || fail 'Select a QD ID or specify --all.'
  choice=--all
fi
if [[ $choice != --all ]]; then
  [[ $choice =~ ^QD-[0-9][0-9]+$ ]] || fail 'Invalid issue ID.'
  awk -v id="$choice" '$1==id {found=1} END {exit !found}' "$tmp/titles" || fail 'Unknown issue ID.'
fi
echo "$mode · $GH_HOST/$repo"
if [[ $mode != preview ]]; then
  gh auth status --hostname "$GH_HOST"
  gh api --paginate "repos/$repo/issues?state=all&per_page=100" \
    --jq '.[] | select(.pull_request == null) | .title' > "$tmp/existing"
fi
n=0
while IFS= read -r title; do
  n=$((n+1))
  id=${title%% *}
  [[ $choice == --all || $choice == "$id" ]] || continue
  if [[ $mode != preview ]]; then
    match=$(awk -v id="$id" '
    function norm(s) {
      s=tolower(s)
      sub(/^qd-[0-9]+[[:space:]]*·[[:space:]]*/, "", s)
      gsub(/[[:space:]]+/, " ", s)
      sub(/^ /, "", s)
      sub(/ $/, "", s)
      return s
    }
    NR==1 { wanted=norm($0); next }
    toupper($0) ~ ("^" id "([^0-9]|$)") || norm($0)==wanted { found=1 }
    END { print found+0 }
  ' <(printf '%s\n' "$title") "$tmp/existing")
    if [[ $match == 1 ]]; then
      echo "Skip existing · $title"
      continue
    fi
  fi
  echo "$title"
  if [[ $mode == publish ]]; then
    gh issue create --repo "$repo" --title "$title" --body-file - < "$tmp/body$n"
    printf '%s\n' "$title" >> "$tmp/existing"
  else
    cat "$tmp/body$n"
  fi
done < "$tmp/titles"
