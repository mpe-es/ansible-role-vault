#!/usr/bin/env bash
###############################################################################
# Filename: tests/assert-no-whitespace-glue.sh
# Role: ansible-role-vault
# Summary: A `{#-` or `{%-` tag strips every newline before it, so after a line
#   of rendered text it glues the next output onto that line (vault.env's
#   VAULT_CACERT, the unseal unit's VAULT_ADDR, vault.hcl's banner). Refuses the
#   pattern in every template; `{%- endmacro` is exempt (it trims macro output).
# Classification: UNCLASSIFIED
###############################################################################
set -euo pipefail
cd "$(dirname "$0")/.."
bad="$(awk 'FNR == 1 { prev = "" }
  {
    if ($0 ~ /^[[:space:]]*\{[%#]-/ && $0 !~ /^[[:space:]]*\{%-[[:space:]]*endmacro/ \
        && prev != "" && prev !~ /(%\}|#\})[[:space:]]*$/)
      print FILENAME ":" FNR ": " $0
    if ($0 !~ /^[[:space:]]*$/) prev = $0
  }' templates/*.j2)"
if [ -n "$bad" ]; then
  echo "FAIL: whitespace-stripping tag after a line of rendered text:"
  echo "$bad"
  exit 1
fi
echo "ok: no whitespace-stripping tag glues template output"
