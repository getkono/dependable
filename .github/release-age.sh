#!/usr/bin/env bash
# Fails if a locked crate, a pinned action or a mise tool was released less than 7 days ago, or
# if its release date cannot be read. Needs curl, jq, mise and an authenticated gh.
#
#   release-age.sh [Cargo.lock] [exemptions file]
set -euo pipefail
cd "$(dirname "$0")/.."

lock="${1:-Cargo.lock}"
exemptions="${2:-.github/release-age-exemptions}"
cutoff="$(jq -nr 'now - 7 * 86400 | todate')"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Every release found, one per line: name, version, date. The date is `-` when unreadable.
releases="$work/releases"

# --- crates: `pubtime` in the crates.io index ---
awk '
  function emit() { if (name != "" && source != "") print name, version, source }
  /^\[\[/ { emit(); name = version = source = "" }
  /^name = /    { gsub(/"/, "", $3); name = $3 }
  /^version = / { gsub(/"/, "", $3); version = $3 }
  /^source = /  { gsub(/"/, "", $3); source = $3 }
  END { emit() }
' "$lock" >"$work/crates"
test -s "$work/crates" || { echo "no crates found in $lock" >&2; exit 1; }

mkdir "$work/index"
awk '{ print $1 }' "$work/crates" | sort -u | while read -r name; do
  lower="$(printf %s "$name" | tr '[:upper:]' '[:lower:]')"
  case "${#lower}" in
    1 | 2) path="${#lower}/$lower" ;;
    3) path="3/${lower:0:1}/$lower" ;;
    *) path="${lower:0:2}/${lower:2:2}/$lower" ;;
  esac
  printf 'url = "https://index.crates.io/%s"\noutput = "%s/index/%s"\n' "$path" "$work" "$name"
done >"$work/curl"
# A request that fails leaves no file, which is reported below as an unreadable date.
curl --silent --show-error --fail --compressed --retry 3 --max-time 30 \
  --parallel --parallel-max 50 --config "$work/curl" || true

while read -r name version source; do
  date=-
  if [ "$source" = "registry+https://github.com/rust-lang/crates.io-index" ] && [ -f "$work/index/$name" ]; then
    date="$(jq -r --arg version "$version" 'select(.vers == $version) | .pubtime // "-"' "$work/index/$name")"
  fi
  echo "$name $version ${date:--}"
done <"$work/crates" >"$releases"

# --- actions: the GitHub release that the pin's comment names, if it is the pinned commit ---
# Every `uses` key counts. One that is not written `uses: owner/repo@<commit> # <tag>` has no date.
# A local action counts as checked only where this looks for it.
find .github/workflows .github/actions \( -name '*.yml' -o -name '*.yaml' \) -print0 |
  xargs -0 awk 1 >"$work/yaml"
{ grep -E "\buses[\"']? *:" "$work/yaml" || true; } | { grep -vE '^ *#' || true; } | sed -E 's/^ *(- +)?//; s/ +$//' | sort -u >"$work/uses"
{ grep -vE '^uses: \./\.github/(actions|workflows)/[^ ]+$' "$work/uses" || true; } | sed -E 's/^uses: *//' >"$work/actions"
test -s "$work/actions" || { echo "no actions found" >&2; exit 1; }

action_release() {
  local pin="$1" tag="${3:-}" repo date=-
  if ! [[ "$*" =~ ^[^/\ ]+/[^\ ]+@[0-9a-f]{40}\ \#\ [^\ ]+$ ]]; then
    echo "$(printf %s "${*:-uses:}" | tr -s ' ' _) unpinned -"
    return
  fi
  repo="$(printf %s "${pin%@*}" | cut -d/ -f1,2)"
  if [ "$(gh api "repos/$repo/commits/$tag" --jq .sha)" = "${pin#*@}" ]; then
    date="$(gh api "repos/$repo/releases/tags/$tag" --jq '.published_at // "-"')" || date=-
  fi
  echo "$repo $tag ${date:--}"
}
export -f action_release
# shellcheck disable=SC2016 # expanded by the inner shell
tr '\n' '\0' <"$work/actions" | xargs -0 -P 8 -I{} bash -c 'set -f; action_release $1' _ {} >>"$releases"

# --- tools: what mise knows about the versions in mise.toml ---
mise ls --current --json |
  jq -r --arg file "$PWD/mise.toml" \
    'to_entries[] | .key as $name | .value[] | select(.source.path == $file) | "\($name) \(.version)"' >"$work/tools"
declared="$(awk '/^\[/ { tools = /^\[tools\]/; next } tools && /^[^#]*=/ { n++ } END { print n + 0 }' mise.toml)"
if [ "$declared" = 0 ] || [ "$(wc -l <"$work/tools")" -ne "$declared" ]; then
  echo "mise does not report exactly the $declared tools in mise.toml" >&2
  exit 1
fi
while read -r name version; do
  date="$(MISE_MINIMUM_RELEASE_AGE=0s mise ls-remote --json "$name" |
    jq -r --arg version "$version" '.[] | select(.version == $version) | .created_at // "-"')" || date=-
  echo "$name $version ${date:--}"
done <"$work/tools" >>"$releases"

# --- verdict ---
failed=0
while read -r name version date; do
  if [[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T ]] && ! [[ "$date" > "$cutoff" ]]; then
    continue
  fi
  if [ "$date" != - ] && awk -v n="$name" -v v="$version" '$1 == n && $2 == v && NF > 2 { found = 1 } END { exit !found }' "$exemptions"; then
    echo "exempt: $name $version ($date)"
    continue
  fi
  failed=1
  if [ "$date" = - ]; then
    echo "$name $version: cannot read its release date" >&2
  else
    echo "$name $version: released $date, less than 7 days ago" >&2
  fi
done <"$releases"
[ "$failed" = 0 ] || { echo "See \"Dependencies\" in CONTRIBUTING.md." >&2; exit 1; }
echo "All $(wc -l <"$releases" | tr -d ' ') releases are at least 7 days old or exempt."
