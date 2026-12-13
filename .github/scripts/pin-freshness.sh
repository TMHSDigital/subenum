#!/usr/bin/env bash
# Reports the pins that a newer release has left behind (#485). Dependabot
# is off and pins are bumped by hand, so the scheduled Vulncheck workflow
# runs this to say which ones are due:
#
#   - SHA-pinned actions (uses: owner/repo@<sha> # <tag>) whose repository's
#     latest release is another commit;
#   - digest-pinned images (FROM image:tag@sha256:...) whose tag now names
#     another digest;
#   - GORELEASER_VERSION and the golangci-lint version in go.yml, and the
#     govulncheck version, against each project's latest release;
#   - the Scoop installer commit in go.yml, against the latest commit that
#     changed install.ps1 (#525);
#   - go.mod's direct requirements, against their latest versions (#525);
#   - go.mod's toolchain line and the Dockerfile's golang:X.Y.Z builder,
#     against the newest Go X.Y patch, which a tag's digest never shows.
#
# A stale pin is a warning annotation and a row in the job summary, never a
# failure: bumping stays a decision. The script fails when it finds no pins
# of a kind, which means the files changed shape and it checks nothing, and
# when two copies of one pin disagree: govulncheck in go.yml and
# vulncheck.yml, golangci-lint in go.yml and .devcontainer/devcontainer.json.
# It needs gh (GH_TOKEN) for the release lookups, docker buildx for the
# image digests and go for the modules; without docker or go those are
# listed as not checked.
set -euo pipefail
cd "$(dirname "$0")/../.."

stale=0
checked=0
unknown=0
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
{
  echo "### Pin freshness"
  echo
  echo "| Pin | Pinned | Latest |"
  echo "|---|---|---|"
} >> "$summary"

row() { # pin, pinned, latest
  echo "| \`$1\` | $2 | $3 |" >> "$summary"
}
warn() { # file, line, message
  echo "::warning file=$1,line=$2,title=Stale pin::$3"
}
note() { # file, line, message
  echo "::notice file=$1,line=$2,title=Pin not checked::$3"
}

# latest_release owner/repo: the highest version among the repository's
# recent published releases. Only plain version tags (v1.2.3) count, so a
# data release such as codeql-action's codeql-bundle-* is not taken for a
# new version, and the highest wins, not the newest: a patch to an older
# major (v5.1.0 after v6.0.0) is not "latest".
latest_release() {
  gh api "repos/$1/releases?per_page=50" --jq '
    [.[] | select((.draft or .prerelease) | not) | .tag_name | select(test("^v[0-9]+([.][0-9]+)*$"))]
    | max_by(ltrimstr("v") | split(".") | map(tonumber)) // empty' 2>/dev/null
}

# latest_tag owner/repo: the highest plain version tag, for a project that
# tags its versions without publishing releases (golang/vuln's releases stop
# at v1.1.4).
latest_tag() {
  gh api "repos/$1/tags?per_page=100" --jq '
    [.[] | .name | select(test("^v[0-9]+([.][0-9]+)*$"))]
    | max_by(ltrimstr("v") | split(".") | map(tonumber)) // empty' 2>/dev/null
}

# --- Actions -----------------------------------------------------------------
# One lookup per repository, however many workflows use it.
declare -A release_tag release_sha
while IFS= read -r hit; do
  file=${hit%%:*}
  rest=${hit#*:}
  line=${rest%%:*}
  text=${rest#*:}
  ref=$(sed -nE 's/.*uses:[[:space:]]*([^[:space:]@]+)@([0-9a-f]{40}).*/\1 \2/p' <<< "$text")
  [ -n "$ref" ] || continue
  action=${ref% *}
  sha=${ref#* }
  tag=$(sed -nE 's/.*#[[:space:]]*([^[:space:]]+).*/\1/p' <<< "$text")
  repo=$(cut -d/ -f1-2 <<< "$action")
  if [ -z "${release_tag[$repo]+x}" ]; then
    release_tag[$repo]=$(latest_release "$repo" || true)
    release_sha[$repo]=""
    if [ -n "${release_tag[$repo]}" ]; then
      release_sha[$repo]=$(gh api "repos/$repo/commits/${release_tag[$repo]}" --jq .sha 2>/dev/null || true)
    fi
  fi
  checked=$((checked + 1))
  if [ -z "${release_sha[$repo]}" ]; then
    unknown=$((unknown + 1))
    note "$file" "$line" "$action: no latest release found to compare with"
    continue
  fi
  if [ "${release_sha[$repo]}" != "$sha" ]; then
    stale=$((stale + 1))
    warn "$file" "$line" "$action is pinned to ${sha:0:7} (${tag:-no tag comment}); the latest release is ${release_tag[$repo]} (${release_sha[$repo]:0:7})"
    row "$action ($file:$line)" "${tag:-?} ${sha:0:7}" "${release_tag[$repo]} ${release_sha[$repo]:0:7}"
  fi
done < <(grep -nE 'uses:[[:space:]]*[^[:space:]]+@[0-9a-f]{40}' .github/workflows/*.yml action.yml || true)
actions=$checked

# --- Tool versions -----------------------------------------------------------
mismatch=0
tool() { # name, owner/repo, pinned version, file, line[, latest_tag]
  local latest
  checked=$((checked + 1))
  latest=$("${6:-latest_release}" "$2" || true)
  if [ -z "$latest" ]; then
    unknown=$((unknown + 1))
    note "$4" "$5" "$1: no latest release found to compare with"
  elif [ "$latest" != "$3" ]; then
    stale=$((stale + 1))
    warn "$4" "$5" "$1 is pinned to $3; the latest release is $latest"
    row "$1 ($4:$5)" "$3" "$latest"
  fi
}
tools=0
if hit=$(grep -nE '^[[:space:]]*GORELEASER_VERSION:[[:space:]]*v[0-9.]+' .github/workflows/go.yml | head -n1) && [ -n "$hit" ]; then
  tool GoReleaser goreleaser/goreleaser "$(sed -E 's/.*GORELEASER_VERSION:[[:space:]]*//' <<< "$hit")" .github/workflows/go.yml "${hit%%:*}"
  tools=$((tools + 1))
fi
# The version under the golangci-lint action's "with:", which the dev
# container installs too.
if hit=$(grep -nA4 'uses: golangci/golangci-lint-action@' .github/workflows/go.yml | grep -E '^[0-9]+-[[:space:]]*version:[[:space:]]*v[0-9.]+' | head -n1) && [ -n "$hit" ]; then
  lint=$(sed -E 's/.*version:[[:space:]]*//' <<< "$hit")
  tool golangci-lint golangci/golangci-lint "$lint" .github/workflows/go.yml "${hit%%-*}"
  tools=$((tools + 1))
  dev=$(grep -oE 'golangci-lint@v[0-9.]+' .devcontainer/devcontainer.json | head -n1 | sed 's/.*@//' || true)
  if [ "$dev" != "$lint" ]; then
    mismatch=$((mismatch + 1))
    echo "::error file=.devcontainer/devcontainer.json,title=Pin mismatch::the dev container installs golangci-lint ${dev:-(none found)}, go.yml lints with $lint"
  fi
fi
# govulncheck, run by version in go.yml and vulncheck.yml: one version.
vuln=$(grep -nE 'govulncheck@v[0-9.]+' .github/workflows/*.yml || true)
if [ -n "$vuln" ]; then
  versions=$(grep -oE 'govulncheck@v[0-9.]+' <<< "$vuln" | sed 's/.*@//' | sort -u)
  if [ "$(wc -l <<< "$versions")" -ne 1 ]; then
    mismatch=$((mismatch + 1))
    echo "::error title=Pin mismatch::the workflows run different govulncheck versions: $(tr '\n' ' ' <<< "$versions")"
  fi
  first=$(head -n1 <<< "$vuln")
  tool govulncheck golang/vuln "$(head -n1 <<< "$versions")" "${first%%:*}" "$(cut -d: -f2 <<< "$first")" latest_tag
  tools=$((tools + 1))
fi

# --- The Scoop installer -----------------------------------------------------
# A commit of ScoopInstaller/Install, not a release: compared with the
# latest commit that changed install.ps1.
scoop=0
if hit=$(grep -nE '^[[:space:]]*SCOOP_INSTALLER_COMMIT:[[:space:]]*[0-9a-f]{40}' .github/workflows/go.yml | head -n1) && [ -n "$hit" ]; then
  scoop=1
  checked=$((checked + 1))
  pinned=$(sed -E 's/.*SCOOP_INSTALLER_COMMIT:[[:space:]]*//' <<< "$hit")
  line=${hit%%:*}
  latest=$(gh api "repos/ScoopInstaller/Install/commits?path=install.ps1&per_page=1" --jq '.[0].sha // empty' 2>/dev/null || true)
  if [ -z "$latest" ]; then
    unknown=$((unknown + 1))
    note .github/workflows/go.yml "$line" "Scoop installer: no latest commit found to compare with"
  elif [ "$latest" != "$pinned" ]; then
    stale=$((stale + 1))
    warn .github/workflows/go.yml "$line" "the Scoop installer is pinned to ${pinned:0:7}; install.ps1 last changed in ${latest:0:7} (update SCOOP_INSTALLER_SHA256 with it)"
    row "Scoop installer (.github/workflows/go.yml:$line)" "${pinned:0:7}" "${latest:0:7}"
  fi
fi

# --- Go modules --------------------------------------------------------------
# go.mod's direct requirements; indirect ones move with them.
if command -v go > /dev/null 2>&1; then
  while read -r path version update; do
    [ -n "$update" ] || continue
    checked=$((checked + 1))
    stale=$((stale + 1))
    line=$(grep -nF "$path $version" go.mod | head -n1 | cut -d: -f1)
    warn go.mod "${line:-1}" "$path is at $version; the latest is $update"
    row "$path (go.mod:${line:-?})" "$version" "$update"
  done < <(go list -mod=readonly -m -u -f '{{if and (not .Main) (not .Indirect)}}{{.Path}} {{.Version}}{{if .Update}} {{.Update.Version}}{{end}}{{end}}' all 2>/dev/null || true)
else
  unknown=$((unknown + 1))
  note go.mod 1 "go is not available, so the modules were not checked"
fi

# --- Images ------------------------------------------------------------------
images=0
have_docker=false
if command -v docker > /dev/null 2>&1 && docker buildx version > /dev/null 2>&1; then
  have_docker=true
fi
declare -A image_digest
while IFS= read -r hit; do
  file=${hit%%:*}
  rest=${hit#*:}
  line=${rest%%:*}
  text=${rest#*:}
  ref=$(sed -nE 's/^FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*([^[:space:]@]+)@(sha256:[0-9a-f]{64}).*/\2 \3/p' <<< "$text")
  [ -n "$ref" ] || continue
  image=${ref% *}
  digest=${ref#* }
  images=$((images + 1))
  checked=$((checked + 1))
  if ! $have_docker; then
    unknown=$((unknown + 1))
    note "$file" "$line" "$image: docker buildx is not available, so its digest was not checked"
    continue
  fi
  if [ -z "${image_digest[$image]+x}" ]; then
    image_digest[$image]=$(docker buildx imagetools inspect "$image" 2>/dev/null | awk '/^Digest:/ { print $2; exit }' || true)
  fi
  now=${image_digest[$image]}
  if [ -z "$now" ]; then
    unknown=$((unknown + 1))
    note "$file" "$line" "$image: the registry gave no digest to compare with"
  elif [ "$now" != "$digest" ]; then
    stale=$((stale + 1))
    warn "$file" "$line" "$image is pinned to ${digest:0:19}; the tag now names ${now:0:19}"
    row "$image ($file:$line)" "${digest:0:19}" "${now:0:19}"
  fi
done < <(grep -nE '^FROM[[:space:]].*@sha256:[0-9a-f]{64}' Dockerfile .devcontainer/Dockerfile .devcontainer/labs/Dockerfile || true)

# --- Go releases -------------------------------------------------------------
# A golang:X.Y.Z-alpine tag keeps its digest when Go X.Y.Z+1 comes out, so
# the digest check above never sees a new Go patch, and nothing else looks
# at go.mod's toolchain line. Both are compared with the newest X.Y patch.

# latest_go_patch X.Y: the highest goX.Y.N tag of golang/go.
latest_go_patch() {
  local minor=${1//./[.]}
  gh api "repos/golang/go/git/matching-refs/tags/go$1." --jq "
    [.[].ref | ltrimstr(\"refs/tags/\") | select(test(\"^go${minor}[.][0-9]+\$\"))]
    | max_by(split(\".\")[2] | tonumber) // empty" 2>/dev/null
}
gos=0
go_patch() { # name, pinned goX.Y.Z, file, line
  local latest
  gos=$((gos + 1))
  checked=$((checked + 1))
  latest=$(latest_go_patch "$(cut -d. -f1-2 <<< "${2#go}")" || true)
  if [ -z "$latest" ]; then
    unknown=$((unknown + 1))
    note "$3" "$4" "$1: no Go release found to compare with"
  elif [ "$latest" != "$2" ]; then
    stale=$((stale + 1))
    warn "$3" "$4" "$1 is $2; the latest patch is $latest"
    row "$1 ($3:$4)" "$2" "$latest"
  fi
}
if hit=$(grep -nE '^toolchain go[0-9]+[.][0-9]+[.][0-9]+$' go.mod | head -n1) && [ -n "$hit" ]; then
  go_patch "go.mod toolchain" "${hit#*:toolchain }" go.mod "${hit%%:*}"
fi
if hit=$(grep -nE '^FROM[[:space:]].*golang:[0-9]+[.][0-9]+[.][0-9]+-alpine' Dockerfile | head -n1) && [ -n "$hit" ]; then
  v=$(sed -nE 's/.*golang:([0-9]+[.][0-9]+[.][0-9]+)-alpine.*/\1/p' <<< "$hit")
  go_patch "Docker builder Go" "go$v" Dockerfile "${hit%%:*}"
fi

if [ "$actions" -eq 0 ] || [ "$tools" -ne 3 ] || [ "$images" -eq 0 ] || [ "$scoop" -eq 0 ] || [ "$gos" -ne 2 ]; then
  echo "::error::found $actions action pins, $tools of 3 tool versions, $images image pins, $scoop of 1 Scoop installer pin and $gos of 2 Go versions: the files changed shape, update .github/scripts/pin-freshness.sh"
  exit 1
fi

if [ "$stale" -eq 0 ]; then
  row "(none stale)" "-" "-"
fi
{
  echo
  echo "$checked pins checked: $stale behind, $unknown not checked."
} >> "$summary"
echo "$checked pins checked: $stale behind, $unknown not checked."
if [ "$mismatch" -gt 0 ]; then
  exit 1
fi
