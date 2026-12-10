#!/usr/bin/env bash
# Checks that every generated completion script parses in the shell it
# targets (#117), and with a second argument that the man page renders
# without a warning (#88). Used by the build job on freshly generated
# assets and by release-snapshot on the ones the archive ships (#525).
# Needs bash, zsh, fish and pwsh, plus groff for a man page.
#
#   check-completions.sh <completions-dir> [<man-page>]
set -euo pipefail
dir="$1"
bash -n "$dir/subenum.bash"
zsh -n "$dir/_subenum"
fish --no-execute "$dir/subenum.fish"
# The parser reports every syntax error; ScriptBlock::Create stops at the first.
pwsh -NoProfile -Command "\$e = \$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$dir/subenum.ps1', [ref]\$null, [ref]\$e); if (\$e) { \$e; exit 1 }"
if [ $# -ge 2 ]; then
  test -z "$(groff -man -ww -z "$2" 2>&1)"
fi
