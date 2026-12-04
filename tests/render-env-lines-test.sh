#!/usr/bin/env bash
###############################################################################
# Filename: tests/render-env-lines-test.sh
# Role: ansible-role-vault
# Summary: vault.env and the vault-unseal unit render one assignment per line
#   with exact values, in every combination of client certificates and HSM PIN.
# Usage: bash tests/render-env-lines-test.sh
# Classification: UNCLASSIFIED
###############################################################################
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
fail=0

render () {  # $1=json extra-vars -> $WORK/out
  cat > "$WORK/r.yml" <<EOF
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    vault_listener_port: 8200
    vault_tls_ca_file: /opt/vault/tls/ca.crt
    vault_tls_cert_file: /opt/vault/tls/tls.crt
    vault_tls_key_file: /opt/vault/tls/tls.key
    vault_hsm_enabled: false
    vault_hsm_pin: ""
    vault_tls_require_client_cert: false
  tasks:
    - ansible.builtin.template:
        src: $ROOT/templates/vault.env.j2
        dest: $WORK/out
        mode: '0600'
EOF
  rm -f "$WORK/out"
  ansible-playbook "$WORK/r.yml" -e "$1" >"$WORK/log" 2>&1
}

# $1=label $2=json extra-vars $3..=exact lines that must each appear alone
check () {
  local label="$1" vars="$2"; shift 2
  if ! render "$vars"; then
    echo "FAIL: $label -- render failed"; sed -n '/fatal/,+3p' "$WORK/log" | head -4; fail=1; return
  fi
  local bad
  bad="$(grep -v -E '^(#.*)?$' "$WORK/out" | grep -v -E '^[A-Z][A-Z0-9_]*=' || true)"
  if [ -n "$bad" ]; then
    echo "FAIL: $label -- line is not a single assignment: $bad"; fail=1; return
  fi
  bad="$(grep -v -E '^(#.*)?$' "$WORK/out" | sed -E 's/^[A-Z][A-Z0-9_]*=//' | grep -E '[A-Z][A-Z0-9_]*=' || true)"
  if [ -n "$bad" ]; then
    echo "FAIL: $label -- a value carries a second assignment (glued lines): $bad"; fail=1; return
  fi
  local want
  for want in "$@"; do
    if ! grep -qxF -- "$want" "$WORK/out"; then
      echo "FAIL: $label -- missing the exact line: $want"; fail=1; return
    fi
  done
  echo "ok: $label"
}

base=(
  'VAULT_ADDR=https://127.0.0.1:8200'
  'VAULT_CACERT=/opt/vault/tls/ca.crt'
  'DBUS_SESSION_BUS_ADDRESS=/dev/null'
)
check 'client certs off, no HSM PIN' '{}' "${base[@]}"
check 'client certs on, no HSM PIN' '{"vault_tls_require_client_cert": true}' "${base[@]}" \
  'VAULT_CLIENT_CERT=/opt/vault/tls/tls.crt' 'VAULT_CLIENT_KEY=/opt/vault/tls/tls.key'
check 'client certs off, HSM PIN' '{"vault_hsm_enabled": true, "vault_hsm_pin": "1234"}' "${base[@]}" \
  'VAULT_HSM_PIN="1234"'
check 'client certs on, HSM PIN' \
  '{"vault_tls_require_client_cert": true, "vault_hsm_enabled": true, "vault_hsm_pin": "1234"}' \
  "${base[@]}" 'VAULT_CLIENT_CERT=/opt/vault/tls/tls.crt' 'VAULT_CLIENT_KEY=/opt/vault/tls/tls.key' \
  'VAULT_HSM_PIN="1234"'

render_unit () {  # $1=json extra-vars -> $WORK/unit
  cat > "$WORK/u.yml" <<EOF
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    vault_listener_port: 8200
    vault_tls_ca_file: /opt/vault/tls/ca.crt
    vault_tls_cert_file: /opt/vault/tls/tls.crt
    vault_tls_key_file: /opt/vault/tls/tls.key
    vault_tls_require_client_cert: false
    vault_service_name: vault
    vault_binary: /usr/bin/vault
    vault_unseal_wait_timeout: 60
  tasks:
    - ansible.builtin.template:
        src: $ROOT/templates/vault-unseal.service.j2
        dest: $WORK/unit
        mode: '0600'
EOF
  rm -f "$WORK/unit"
  ansible-playbook "$WORK/u.yml" -e "$1" >"$WORK/log" 2>&1
}

# $1=label $2=json extra-vars $3..=exact Environment= lines
check_unit () {
  local label="$1" vars="$2"; shift 2
  if ! render_unit "$vars"; then
    echo "FAIL: unit $label -- render failed"; sed -n '/fatal/,+3p' "$WORK/log" | head -4; fail=1; return
  fi
  local bad
  bad="$(grep -E '^Environment=' "$WORK/unit" | grep -v -E '^Environment=[A-Z][A-Z0-9_]*=[^ #]+$' || true)"
  bad+="$(grep -E '^Environment=[A-Z][A-Z0-9_]*=.*[A-Z][A-Z0-9_]*=' "$WORK/unit" || true)"
  if [ -n "$bad" ]; then
    echo "FAIL: unit $label -- Environment line carries more than one value: $bad"; fail=1; return
  fi
  local want
  for want in "$@"; do
    if ! grep -qxF -- "$want" "$WORK/unit"; then
      echo "FAIL: unit $label -- missing the exact line: $want"; fail=1; return
    fi
  done
  echo "ok: unit $label"
}

unit_base=(
  'Environment=VAULT_CACERT=/opt/vault/tls/ca.crt'
  'Environment=VAULT_ADDR=https://127.0.0.1:8200'
)
check_unit 'client certs off' '{}' "${unit_base[@]}"
check_unit 'client certs on' '{"vault_tls_require_client_cert": true}' "${unit_base[@]}" \
  'Environment=VAULT_CLIENT_CERT=/opt/vault/tls/tls.crt' 'Environment=VAULT_CLIENT_KEY=/opt/vault/tls/tls.key'

exit "$fail"
