#!/usr/bin/env bash
###############################################################################
# Filename: tests/assert-no-whitespace-glue.sh
# Summary: A {#- or {%- tag that starts a line strips the newlines before it, so
#   after a line that emits text it glues the next output onto that line.
# Classification: UNCLASSIFIED
###############################################################################
set -euo pipefail
cd "$(dirname "$0")/.."
scan() {
  awk '
    FNR == 1 { prev = ""; incomment = 0 }
    {
      line = $0
      if (incomment) { if (line ~ /#\}/) { incomment = 0; prev = "{# #}" }; next }
      if (line ~ /^[[:space:]]*\{[%#]-/ && line !~ /^[[:space:]]*\{%-[[:space:]]*endmacro/ \
          && prev != "" && prev !~ /^[[:space:]]*(\{[%#][^}]*[%#]\}[[:space:]]*)+$/)
        print FILENAME ":" FNR ": " line
      if (line ~ /\{#/ && line !~ /#\}/) incomment = 1
      if (line !~ /^[[:space:]]*$/ && line !~ /^[[:space:]]*\{#/) prev = line
      else if (line ~ /^[[:space:]]*\{#.*#\}[[:space:]]*$/) prev = line
    }' "$@"
}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf 'A=a{%% set u = 1 %%}\n\n{#- x #}\nB=b\n' > "$T/glue.j2"
printf '{%% if x %%}\n{#- x\n{%%- not a tag\n#}\nB=b\n{%% endif %%}\n' > "$T/ok.j2"
[ -n "$(scan "$T/glue.j2")" ] || { echo "FAIL: guard misses text before a tag-ending line"; exit 1; }
[ -z "$(scan "$T/ok.j2")" ] || { echo "FAIL: guard flags a tag-only line or comment body"; exit 1; }
bad="$(scan templates/*.j2)"
if [ -n "$bad" ]; then
  echo "FAIL: whitespace-stripping tag after a line that emits text:"
  echo "$bad"
  exit 1
fi
echo "ok: no whitespace-stripping tag glues template output"
