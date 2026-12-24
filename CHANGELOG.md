# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **`grep -q` no longer reads from a pipe in `ci.yml` or the init-capture durability
  test.** Under `pipefail`, `grep -q` exiting on its first match can kill the writer
  with SIGPIPE, so a match reports as a failure. The HSM PIN leak check did not set
  `pipefail` and was unaffected, but adding it could have hidden a leak. shellcheck
  0.12.0 reports the pattern as SC2337.

- **`vault.env` and `vault-unseal.service` rendered two variables on one line.** A
  `{#-` comment opener stripped the newline that ends the `VAULT_CACERT=` line in
  `vault.env` and the `VAULT_ADDR=` line in the unseal unit. In `vault.env` the next
  variable was glued onto the CA path (`DBUS_SESSION_BUS_ADDRESS`, or
  `VAULT_CLIENT_CERT` with client certificates on), so `retry_join` could not load
  the CA and no follower ever joined a Raft cluster. In the unseal unit, with
  `vault_tls_require_client_cert` true, `VAULT_ADDR` absorbed the next `Environment=`
  directive, so boot-time auto-unseal could not reach Vault; with it false, systemd
  ignored the glued comment words and auto-unseal was unaffected. `vault.hcl.j2` had
  the same `{#-` opener after its header banner (two comment lines joined, harmless);
  `tests/assert-no-whitespace-glue.sh` now refuses the class in every template. Found on a 3-node RHEL 9.9 bring-up. `tests/render-env-lines-test.sh`
  renders both files in every client-certificate and HSM-PIN combination and asserts
  one exact assignment per line.

### Added

- **Vault Raft HA: the role now stands a cluster up, where before it configured nodes
  and stopped.** `README.md` documented the old behaviour accurately — *"every host
  initializes itself — you get N independent single-node Vaults, each with its own root
  token and key shares"* — with a **green play**. That was the production blocker.

  **New `vault_cluster_members`** renders one `retry_join` stanza per peer, which is the
  Raft join contract; HashiCorp's own example shows four stanzas, and the docs state
  *"There can be one or more retry_join stanzas."* Entries are **bare host or IP** — the
  template adds the scheme and port and brackets an IPv6 literal, because
  `https://2001:db8::10:8200` does not parse. `vault_cluster_leader_addr` remains for
  back-compat, is deprecated for HA, and is now **mutually exclusive** with the peer
  list: it is where an HA VIP usually goes, and the VIP is client-only.
  The VIP is for client traffic, not for joining — an operator ruling, not a derived
  impossibility: `/v1/sys/health`'s status codes are overridable.

  **New `vault_init_host`** names the one node that runs `operator init`. Empty means
  this host, which is the single-node case. `run_once` was rejected for this after
  measurement: it **propagates the registered result to every host**, and under `serial`
  it runs **once per batch** — so it is not a split-brain guard at all.

  **Followers read the init register through `hostvars`**, which is what makes cluster
  unseal possible: `operator init` runs on one node, and the shares live only in that
  node's register. One key set exists per **cluster**, applied to each node
  individually — *"When you use the Shamir seal with multiple nodes, you must unseal
  each node with the required threshold of shares."*

  **The order is leader, wait, followers.** A Shamir `operator init` leaves the node
  **sealed**, and a sealed node cannot serve the raft bootstrap challenge — so no
  follower can join until the leader is unsealed, and a join wait placed before that
  unseal deadlocks and fails every follower after its retries. The role unseals the
  init host, waits for each other node to report `initialized`, then unseals them.

  **Follower unseal is gated on `vault_init_unseal`, not inferred from the seal type** —
  desired state is stated. Both `audit enable` tasks and all four capture tasks are
  init-host-scoped: audit devices are cluster-wide, so an unscoped second node returns
  *"path already in use"* with no `failed_when` and the rescue fails the play; and
  unscoped capture would write the same root token and the same shares into N
  controller directories. `Warn left sealed` now fires per node, so a node the operator
  chose to leave sealed says so rather than being silent.

  **New preflight gate `tasks/preflight/cluster.yml`**, placed beside `edition` because
  both validate inputs and probe nothing. It rejects two simultaneous join sources, a
  malformed peer, a member list with no named init host, and an init
  host absent from the play — that last one **fails closed**, because an absent init
  host yields an empty register on every host and the capture, the unseal and the
  init-capture durability gate would all skip while the play reported success.

  **New `docs/runbooks/cluster-bringup.md`** carries the bring-up sequence, the custody
  step, the encrypted-volume requirement (V-256898 CAT I, V-263600 CAT II), and a
  failure table.

  **Stated limits, not implied capability.** CI verifies **configuration presence, not
  behaviour** — cluster formation, leader election, follower join and unseal convergence
  are exercised by no test, by decision. There are **no day-2 cluster operations**. And
  **a re-run does not unseal**: initialization is skipped on an initialized cluster, so
  a Shamir cluster that reboots with the default `vault_auto_unseal_enabled: false`
  comes back sealed, stays sealed, and the play reports success. Every HA claim surface
  moved together — `README.md` (maturity banner, HA example, variable table, Known
  Limitations), `meta/main.yml` and `meta/argument_specs.yml`, which feeds `ansible-doc`
  and AAP surveys.

  **Peer validation is `ansible.utils.ipaddr` plus a DNS-label pattern, not
  `urlsplit('scheme')`.** The first version was measured wrong in **both** directions on
  core 2.21.4. A URI scheme may begin with any letter, so `fd00::10` — the ULA range an
  airgapped enclave actually numbers with — parsed as `scheme=fd00` and every
  letter-leading IPv6 (`fe80::1`, `abcd::1`) was **rejected**; while `10.0.0.1:8200`
  begins with a digit, yielded no scheme, **passed**, and rendered
  `https://[10.0.0.1:8200]:8200` into `vault.hcl`. Empty strings, whitespace, paths,
  queries, CIDR prefixes and `999.999.999.999` passed too. The replacement is verified
  by `tests/peer-shape-table-test.sh`, a 37-case truth table that LOADS the real
  expressions out of `tasks/preflight/cluster.yml` and `vars/main.yml` rather than
  transcribing them, and that proves itself able to fail on six clause-level mutations. `ipaddr` is task-side only: the template stays
  filter-free because `tests/render-hsm-pin-test.sh` renders it under plain Jinja.

  **mTLS reaches every Vault call, not just `retry_join`.** With
  `vault_tls_require_client_cert: true` the listener demands a client certificate from
  **every** caller. The role sent only `VAULT_CACERT` on the CLI and only `ca_path` on the
  API, so the first `vault status` failed TLS **before initialization began** — and so did
  unseal, the join wait, identity, verification, audit and the rescue. The boot auto-unseal
  unit was the same: it runs `vault status` and `vault operator unseal`, so it would have
  timed out at every reboot and left the cluster sealed, which is the precise failure that
  service exists to prevent. `VAULT_CLIENT_CERT`/`VAULT_CLIENT_KEY` now go on all five CLI
  environment blocks, `templates/vault-unseal.service.j2` and `templates/vault.env.j2`;
  `client_cert`/`client_key` on all five `uri` calls. New
  `tests/assert-vault-calls-carry-client-certs.sh` sweeps **every** surface rather than one
  file — the omission above was missed precisely because the first guard was scoped to
  `tasks/service.yml` — and requires **both** halves, because a certificate without its key
  is not an identity. Its meta-gate `tests/assert-mtls-reachability-mutations.sh` kills
  seven omissions; it caught that the guard was ignoring its root argument and silently
  re-checking the real tree, which would have made every mutation claim false.

  **Every boolean rendered into `vault.hcl` is normalized, not just the mTLS one.** This
  was never one line. `{{ x | lower }}` renders the **string** `"yes"` as `= yes`, which is
  not an HCL boolean literal, so an input `meta/argument_specs.yml` declares `type: bool`
  produced invalid configuration — and it applied to `ui`, `disable_mlock` (which keeps
  secrets out of swap), `disable_performance_standby`, `generate_key` and
  `tls_disable_client_certs`. A bare `{% if vault_hsm_enabled %}` was the same defect in
  its other form: the string `"false"` is truthy to Jinja, so it would have rendered a
  `pkcs11` seal stanza onto a node with no HSM. One `hcl_bool()` macro now normalizes all
  of them.

  **`vault_cluster_leader_addr` can no longer drive initialization.** The scalar renders a
  `retry_join` but names no initializer, and all six orchestration gates scoped on
  `vault_cluster_members` — so a host configured with only the scalar and
  `vault_initialize: true` ran `vault operator init` **locally**, creating a second Raft
  cluster with a different root token and key set, while every HA identity check sat behind
  a member-list gate and never ran. That is the precise independent-cluster green-success
  failure this work exists to eliminate, surviving on the deprecated path. Preflight now
  rejects the pairing; the scalar's supported use — `vault_initialize: false`, configuring a
  node to join a cluster initialized elsewhere — is unchanged. The HA predicate itself is now
  **one** `__vault_ha_cluster` definition rather than six inline copies, because six copies
  are how a join source stayed invisible to all six gates simultaneously.

  **Behaviour change for existing consumers of `vault_cluster_leader_addr`.** It is now
  validated to the same bare host-or-IP shape as `vault_cluster_members`. That shape was
  already the documented one — the README example on `main` is a bare hostname — but a
  consumer who happened to pass `https://host` or `host:8200` previously got a silently
  malformed `leader_api_addr` and a green play; they now get a loud preflight failure
  naming the value. That is the intended trade: the previous behaviour was a broken
  cluster reported as success. **It also inherits the peer gate's deliberate rejection of
  an all-numeric name** such as `123` — legal DNS syntax, but here it is a mistyped
  address — so a consumer using one must rename the host or supply its IP.

  **`retry_join` has ONE definition.** The legacy `vault_cluster_leader_addr` scalar
  rendered its own copy of the stanza, so it silently missed **both** the IPv6 bracketing
  and the mTLS client credentials the peer loop had gained — `fd00::99` rendered as
  `https://fd00::99:8200`, unbracketed and invalid, and the stanza had no client identity
  at all. It also had **no shape validation whatever**: every rejection class built for
  `vault_cluster_members` simply did not apply to it. Both paths now render through one
  Jinja macro and are validated by one gate, which makes the divergence unrepresentable
  rather than merely fixed.

  **`tests/render-retry-join-test.sh` now checks HCL STRUCTURE, not only field names.**
  The first version of that shared macro used `{%- if %}`, which strips the preceding
  newline and rendered two attributes on one line with `}` on the end of another — invalid
  HCL that every name-based check passed. The structural assertion (one assignment per
  line, no assignment sharing a line with a brace) was verified to fail on exactly that
  malformation.

  **The rendered condition matches Ansible's own boolean set.** `{% if x | default(false) %}`
  rendered credentials for the **string** `"false"`; a first correction to
  `| lower == 'true'` then read `1` and `"yes"` as false, although
  `meta/argument_specs.yml` types the variable `bool` and every task-side `| bool` reads
  them as true — so mTLS was on everywhere except the rendered files. It is now
  `['true', 'yes', 'on', '1']` **plus a numeric arm**, matching what ansible-core 2.21.4's
  `bool` filter actually accepts — measured across 20 forms with zero disagreements,
  including the float `1.0`, which `| bool` reads as **true** via its `value == 1` fallback
  while every string comparison sees `"1.0"`. Argument-spec validation does **not** write a
  coerced value back, so that float genuinely reaches the template. The predicate is
  Jinja-builtin only in `vault.hcl.j2`, which alone must render under plain Jinja;
  `vault.env.j2` and `vault-unseal.service.j2` are always Ansible-rendered and simply use
  `| bool`, which agrees by construction. `tests/render-mtls-env-test.sh` renders all three
  templates across sixteen boolean forms each and checks each pattern is non-vacuous — its own first version matched
  the listener's `tls_require_and_verify_client_cert` line instead of the `retry_join`
  fields, so every case had been passing or failing for the wrong reason.

  **`retry_join` now carries client credentials when the listener demands them.** With
  `vault_tls_require_client_cert: true` the stanza sent only the CA, so a follower could
  not authenticate to the leader and never joined — HA was silently incompatible with the
  role's own mTLS setting. `leader_client_cert_file` and `leader_client_key_file` are
  rendered from the node's own listener identity, which therefore needs `clientAuth` in
  its extended key usage.

  **The join wait covers an HSM cluster.** Those nodes unseal themselves, but they still
  have to **join**; excluding them meant a follower with broken `retry_join` TLS or
  unreachable peers stayed uninitialized under a green play, so "HSM support" meant
  configuration only, not a cluster that stood up.

  **New cross-node cluster-identity assert.** Every other gate keys on a node's **own**
  `initialized` flag, so N nodes each initialized separately — N independent Vaults with
  N key sets — all report initialized, every gate skips, and the play is green over a
  split cluster. That is the precise failure this work exists to prevent. Each node's
  `cluster_id` is now compared with the init host's. Limit: `seal-status` carries
  `cluster_id` only while a node is **unsealed**, so a cluster deliberately left sealed
  is not checked.

  **`strategy: free` now fails loudly instead of skipping silently.** Under the default
  `linear` strategy the task barrier guarantees a follower reads a populated register;
  `free` removes it, so a follower could run ahead of the init host, read an empty
  register, skip the unseal, the join wait and every verification, and leave a sealed
  unjoined node under a green play.

  **`--check` no longer reports a false initialization failure.** `vault status` lacked
  `check_mode: false`; measured on core 2.21.4, a skipped command still carries `rc=0`
  with an **empty** `stdout`, so the parse passed its rc gate, `from_json('')` raised, and
  the rescue reported an initialization failure that never happened.

  Covered by `tests/render-retry-join-test.sh`, which renders the **real**
  `templates/vault.hcl.j2` across thirteen cases (deleting the `retry_join` loop fails
  ten of them), by `tests/assert-ha-init-orchestration.sh`, which locks the gates
  **and** the data expressions, and by its meta-gate
  `tests/assert-ha-init-mutations.sh` — **37 mutations, all killed, every one
  asserting it applied** so a stale anchor cannot fake a pass. The `no_log` sweep is
  **positive and data-keyed**: it stringifies the whole task, covers the `rescue`, and
  names the register variables as well as the JSON field names, because
  `debug: var=__vault_init_source` dumps the root token while naming no field at all.
  The **lint job now installs `requirements.txt`** as well, because that is the job which
  runs the behavioural suites and `peer-shape-table-test.sh` evaluates the role's real
  `ansible.utils.ipaddr` expressions, which need `netaddr` on the controller;
  `tests/assert-lint-job-can-run-the-tests.sh` keeps the two in step.
  Plus fourteen behavioural cases in `molecule/preflight/verify.yml`. Three parallel guard surfaces moved with the new
  gate: both preflight locks' gate lists and the `ALLOW` set in
  `assert-facts-via-ansible-facts.sh`. (#44)

- **Vault Enterprise license deployment.** `vault_edition` accepted Enterprise
  builds and `tasks/install.yml` installed the RPM, but the role had no license
  handling at all — no `vault.hclic`, no `license_path`, and no acknowledgement
  anywhere that an Enterprise build needs a licence to deliver Enterprise
  features. Selecting an Enterprise edition produced a node with no entitlement
  and nothing in the role explaining why. New `vault_license_content` takes the licence as
  **plain text** (confirmed against a real `.hclic`), rendered to
  `{{ vault_config_dir }}/vault.hclic` as `root:vault 0640` with `no_log` and
  `diff: false` — the ownership model #77 established for TLS material, where
  vault reads through the group and does not own its own trust material.
  `license_path` is added inside the **existing**
  `vault_edition is match('vault-enterprise')` branch in `vault.hcl.j2`, which
  already covered every Enterprise variant by prefix, so no new conditional.
  `tests/assert-root-owned-posture.sh` gains the file and its tripwire moves
  8 → 9, because `'vault_config_file' in dest` is false for `vault.hclic` and
  the licence would otherwise have sat outside the one lock that keeps
  secret-bearing deploys root-owned. **There is deliberately no preflight gate
  for a missing licence** (operator ruling) — but see the licence-state entry
  under **Fixed**: the original justification for that ruling rested on an
  unverified claim about the binary, and the ruling now rests on the cost of the
  extra code path instead. Note the config now
  references `license_path` unconditionally for Enterprise; `VAULT_LICENSE` and
  `VAULT_LICENSE_PATH` still take precedence, so existing env-var deployments
  are unaffected. (#42)


- **A dev-dependency manifest, and a `CONTRIBUTING.md` that no longer misdirects
  every new contributor.** The setup section instructed contributors to install
  the development toolchain with `pip install -r requirements.txt`
  (`CONTRIBUTING.md:57`, `:68-69`, `:90`). That file pins the **runtime** chain
  only — `hvac` for `community.hashi_vault` on the target and `netaddr` for
  `ansible.utils.ipaddr` on the controller — and contains **not one** of the
  tools the same document then requires them to run. Anyone following the
  documented setup verbatim ended up without `yamllint`, `ansible-lint`,
  `molecule`, `pre-commit` or `ansible-core`, and discovered it when a gate
  failed or, worse, when CI caught what they could not run locally. The
  authoritative tool list was in practice `.github/workflows/ci.yml`, duplicated
  across five install sites and unpinned. New `requirements-dev.in` /
  `requirements-dev.txt`, compiled with the same
  `pip-compile --generate-hashes` discipline `requirements.txt` already uses, now
  carry that toolchain — and **CI installs from it**, so contributors and CI share
  one hash-verified list and the five duplicated install blocks collapse to a
  file reference. The two manifests hold zero packages in common, verified before
  wiring, so installing both cannot silently re-resolve the other. `shellcheck`
  is deliberately absent: it is a system package, declared in `bindep.txt`, and
  #47 tracks consolidating its coverage. Unblocks #61, whose opt-in pre-push hook
  cannot work until the tools it invokes are installable. (#65)


- **Preflight gate for the certificate SAN contract.** Preflight verified that the
  TLS trio *exists* and never looked inside it, so a certificate missing the
  `127.0.0.1` IP SAN passed all twelve gates, the role converged the host in full
  — package installed, config written, STIG hardening applied, firewall opened —
  and only then did init and unseal fail at service start. Same
  late-failure-after-mutation class Phase 1 exists to eliminate, on the **default**
  TLS path. Measured on live hardware rather than inferred: a certificate carrying
  `DNS:<fqdn>` and the node's own IP but no loopback SAN yields `x509: certificate
  is valid for 10.110.11.55, not 127.0.0.1` from the loopback callers, while the
  **same certificate works via the FQDN** — it is not invalid, merely unusable by
  this role. The gate checks the two things the role itself depends on: the
  loopback IP SAN, and the `vault_api_addr` host encoded to match its **type**
  (a `DNS:` SAN does not validate `https://10.0.0.5`). It inspects on the
  **controller** for the managed path and the **target** for the staged path,
  since that is where each certificate lives; a relative `vault_tls_src_cert` and
  `vault_tls_source: vault_pki` are **reported as uninspectable, never rejected**,
  following the precedent set by #80. **Hostname verification is delegated to
  `openssl x509 -checkhost`/`-checkip`, not reimplemented** — an earlier revision
  compared strings and rejected `DNS:*.example.com` for `vault.example.com`, a
  certificate every TLS client accepts. A certificate matching only through its
  **Common Name is rejected**, because openssl falls back to CN when no `dNSName`
  SAN exists while Vault's Go client has ignored CN since 1.15 — accepting it
  would pass preflight and fail at service start, the exact failure this gate
  prevents. `vault_api_addr` is parsed with `urlsplit` rather than a regex, so
  the documented bracketed IPv6 form works. **Decisions are made on openssl's
  printed result, never its exit code**, which is not portable: the
  `ubuntu-latest` runner's openssl returns 0 for a mismatch that EL9's 3.5.8 and
  macOS brew's 3.6.4 both return 1 for, so an rc-based gate passed a certificate
  with no loopback SAN in CI while correctly failing it locally. **A missing
  openssl fails the gate**, the same posture the port gate takes for a missing
  `ss` and the DNS gate for a missing `getent`: a host without the tool is broken
  rather than merely unverified, and skipping would let the gate stop gating
  without saying so. Where openssl is *present but* does not implement
  `-checkhost`/`-checkip` — LibreSSL, which is what a stock macOS controller
  resolves — the gate **reports the contract as unverified and skips**, the same posture it already takes for a relative
  source and for `vault_pki`, rather than failing or silently believing a usage
  error. Scope is deliberately narrow — expiry, key
  size, chain trust and EKU are out of scope, so a pass is never mistaken for
  "this certificate is good". Five behavioural cases in the container-free
  harness. (#85)
- **Preflight gate for the role-managed TLS path.** `vault_manage_tls: true` had
  no preflight coverage at all: `vault_tls_src_cert`/`_key`/`_ca` and
  `vault_pki_mount`/`_role` all default to `""` and pass argspec validation, so an
  operator who enabled managed TLS and forgot the sources got a converged
  repository, an installed package, created directories and applied SELinux
  contexts — and only then a copy failure on an empty `src`. The new
  `managed_tls` gate is the exact mirror of the existing `tls` gate's inverted
  polarity. A source being **set** is always required — no search order rescues
  an unset variable. Beyond that the gate verifies only what it can answer
  without guessing: an **absolute** path is statted **on the Ansible controller**
  (where `copy` resolves `src`; checking the target would answer a different
  question) and must be readable, while a **relative** path — the
  `files/vault-tls.crt` shape this project's own examples use — is reported as
  unverifiable and left to `copy`'s search path, never rejected. Reimplementing
  that search order inside a gate is how a gate becomes a subsystem. Also
  documents that `vault_pki` cannot
  bootstrap a first node, since issuing from Vault's PKI engine requires a Vault
  already serving on the certificate being requested. (#80)

- Initial Vault role implementing all nine task phases: install, user and
  directory layout, TLS, configuration, systemd, initialization, audit, STIG
  remediation, and verification. (#1)
- EL10 support in CI, and capture of Vault initialization output. (#21)
- fapolicyd trust management for the Vault binary and the role's helper
  scripts, so the role remains functional on hosts with fapolicyd enforcing.
  (#29)
- Secure-by-default initialization key handling: unseal shares and the root
  token are no longer written to the node by default. The root token is
  returned to the controller only, and whether shares land on the node is
  gated explicitly by `vault_auto_unseal_enabled`. (#53, closes #34)
- Explicit happy-path unseal verification. The role previously had none;
  success depended implicitly on later `audit enable` calls failing against a
  sealed Vault. Now performs a `GET /v1/sys/seal-status` and asserts
  `sealed == false`. (#54)
- Static regression gate asserting that no unseal key can reach process argv,
  wired into the CI `lint` job so the fixed defect cannot be reintroduced.
  (#54)
- Static ownership lock asserting that every posture-defining file deploy,
  including the Vault-PKI branch that has no runtime coverage, remains
  root-owned, with a count tripwire so a dropped or renamed deploy fails
  rather than being silently skipped. (#56)
- New systemd-capable `molecule/hsm` scenario (EL8/9/10) verifying HSM PIN
  delivery without requiring a real HSM. (#55)
- Community health files: `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`,
  issue forms, and a pull request template.
- CODEOWNERS and Dependabot conventions aligned with the sibling repositories.
  (#24)


- **`vault_repo_source`** (`hashicorp` | `mirror` | `satellite`, default
  `hashicorp`) — declares how the Vault RPM reaches the host and decides which
  repo gates apply. `satellite` writes **no** repo file, since
  `subscription-manager` owns the client repo configuration; preflight verifies
  registration instead. Content-view reachability and install scoping are
  tracked in #68. RHEL only. (#36)
- **TLS material gate** — with `vault_manage_tls: false` (the default),
  preflight now verifies the certificate, key and CA all exist and are regular
  files, instead of letting a missing file surface at service start. (#36)
- **Repo-source coherence gate** — `mirror` mode must not NAME the public
  HashiCorp host, checked for both `vault_repo_url` and `vault_repo_gpg_key`.
  It compares the parsed hostname and performs no name resolution, so an alias
  or CNAME to the public endpoint still passes;
  the target fetches the key directly, so overriding only the URL still reaches
  the internet. (#36)
- **Certificate SAN contract** documented with a worked `openssl` request:
  a `127.0.0.1` IP SAN plus whatever `vault_api_addr` advertises (the host
  FQDN by default). No `localhost` DNS SAN is required —
  the issue body's claim to the contrary was wrong and is corrected there. (#36)
- `tests/assert-preflight-gate-order.sh` — static lock on the gate sequence and
  the tag surfaces, wired into the CI lint job. (#36)
- `molecule/preflight` scenario proving that each COVERED gate fires on its own
  cause and stays silent when its feature is toggled off. FIPS, SELinux, OS family,
  OS version and DNS are not exercised behaviourally and are locked statically
  instead; the "ss entirely absent" arm is untested. (#36)

### Deferred to follow-up issues

- **Satellite content reachability and install-transaction scoping** — verifying
  that the content view publishes Vault, and scoping `dnf` to the verified
  repository set, are tracked in
  [#68](https://github.com/mpe-es/ansible-role-vault/issues/68). In `satellite`
  mode `dnf` still resolves across every enabled repository.
- **TLS readability by the Vault account** — the staged-material gate proves the
  files exist and are regular files. Proving the service account can read them
  (ACL evaluation and full pathname resolution) is tracked in
  [#69](https://github.com/mpe-es/ansible-role-vault/issues/69).

### Changed

- **Every pre-commit hook now runs from the hash-pinned dev lock.** yamllint,
  ansible-lint, and the `pre-commit-hooks` hygiene hooks are `repo: local`,
  `language: unsupported` hooks, and `pre-commit-hooks==5.0.0` is pinned in
  `requirements-dev.in`. The hook config no longer carries its own ansible-lint
  `rev`, ansible-core `additional_dependencies`, or `language_version`, so the
  three coupled hook versions the old comments warned about no longer exist and
  Dependabot's bumps to `requirements-dev.txt` cannot be blocked by a stale hook
  (#141, #145). The yamllint hook ran v1.35.1 against 1.38.0 in the lock. The
  config requires pre-commit 4.5.0 or later (`minimum_pre_commit_version`).
  This supersedes the entries below that describe `.pre-commit-config.yaml` as
  a coupled ansible-core, ansible-lint, or Python pin site (#65, #91): that
  site no longer exists.
- **`tests/assert-core-pin-coupling.sh` enforces the new hook shape.** Every
  hook must be `language: unsupported` with no `additional_dependencies`, and
  every `repos` entry must be `repo: local` with no `rev`. The ansible-lint and
  yamllint hooks must each exist exactly once, run their own `entry`, and carry
  nothing that narrows when or on what they run (`stages`, `files`,
  `exclude`, `types_or`, `exclude_types`; yamllint keeps exactly
  `args: [-c, .yamllint]` and `types: [yaml]`, ansible-lint no `args` or
  `types`); the config may not set top-level `default_stages`, `files`, or
  `exclude`. ansible-lint also needs `pass_filenames: false` and
  `always_run: true`. `minimum_pre_commit_version`
  must be `>= 4.5.0` (compared numerically), and `pre-commit-hooks` must be
  pinned once in `requirements-dev.in` and agree with the lock. Twenty-four new
  negative controls prove each check fails for its stated reason; the four
  controls and the `language_version` Python check tied to the removed hook
  pins are gone. The development, release, CI, and Dependabot coupling checks
  are unchanged.
- **CI lint runs `pre-commit run --all-files`** in place of separate yamllint
  and ansible-lint steps; shellcheck, the behavioral suites, and the static
  guards are unchanged, and CI gains actionlint (SHA-pinned v1.83.0), which the
  sibling roles already run. Every CI install uses `--require-hashes`.
  `check-added-large-files` runs with `--enforce-all` and
  `check-merge-conflict` with `--assume-in-merge`, so both act in CI instead of
  passing every file.
- **Collections are pinned exactly and kept current by Renovate.**
  `requirements.yml` pins `ansible.utils` 6.1.1, `ansible.posix` 2.2.2,
  `community.general` 14.0.1, and `community.hashi_vault` 7.1.0 (the versions
  the old `>=` ranges already resolved to). Galaxy has no Dependabot ecosystem,
  so `.github/renovate.json5` enables only Renovate's `ansible-galaxy` manager,
  with a 7-day minimum release age (10 for majors) matching this repo's
  Dependabot cooldown.
  `.ansible-lint` runs `offline: true`, so ansible-lint uses the collections CI
  installs instead of resolving its own at lint time. Consumers who install
  from `requirements.yml` now get exactly the tested versions; the README's
  collection tables, MPE EE comparison, and AAP checklist use the pins, and the
  EE as last measured predates them.
- CONTRIBUTING installs both manifests with `--require-hashes` and the
  collections with `ansible-galaxy`, and its pre-commit section documents the
  local-hook contract.

- Coordinated the Ansible Core 2.21.5 toolchain pin across CI, the contributor
  lock, and the minimal hash-pinned release environment. Dependabot isolates
  `ansible-core` updates from the remaining Python dependency group so a
  coupled Core update cannot hold unrelated security updates. The release job
  now installs only the dependency closure required for `ansible-galaxy`,
  rather than the full contributor toolchain while holding the Galaxy
  publication credential. `tests/assert-core-pin-coupling.sh` rejects
  incomplete version updates while preserving Dependabot security visibility.

- **CI tested a Python / ansible-core pair nothing ran.** CI verified Python 3.11 /
  ansible-core 2.19.13; `mpe-ee-rhel9` — the EE this role executes in under AAP —
  runs 3.12.13 / 2.21.4. Zero of the 23 CI jobs exercised the combination in the
  execution path, so every verified claim in the repository was measured on a pair
  nothing used. That is #78's defect one layer out: #78 ended the divergence between
  a developer's machine and CI, and never asked about CI versus the runtime.

  Both values now move to the EE's pair. `requirements-dev.in` pins
  `ansible-core==2.21.4` and `ci.yml` sets `PYTHON_VERSION: "3.12"`; the pin and the
  interpreter are coupled, because core 2.20+ requires Python >= 3.12. Also moved:
  `release.yml`, `.pre-commit-config.yaml` (`language_version` **and** the
  `additional_dependencies` core pin — `pre-commit` resolves those itself and cannot
  read the manifest), `meta/main.yml`, `meta/argument_specs.yml`, `bindep.txt`,
  `requirements.yml`, `README.md` and `CONTRIBUTING.md`. Both lockfiles were
  regenerated on `python:3.12-slim`.

  **The porting risk was smaller than the issue predicted, measured rather than
  assumed.** The issue warned that 2.16 → 2.21 crosses the 2.19 templating overhaul;
  CI was already at 2.19.13, so that boundary was behind us. Across 2.19 → 2.21 only
  two changes touch a role like this one, and both are inert here: 2.20 renames
  `result.exception` to `failed_when_suppressed_exception` under `failed_when`
  suppression — this role uses `failed_when: false` in thirteen places and consumes
  `.exception` in none — and 2.20 makes argument-spec validation coerce `None` to `''`
  for `type: str`, which matches what the role's twelve empty-defaulted string
  variables already assume via `default('', true)`. Recompiling the dev lock changed
  exactly one package: `ansible-core`. Nothing else moved.

  **EL8 controller support is retained, not dropped.** `python3.12` is in EL8
  AppStream — measured `3.12.14-1.el8_10` — so all three claimed platforms can host a
  controller at the new floor. `CONTRIBUTING.md` no longer routes contributors
  through EPEL for it.

  `min_ansible_version` moves 2.17 → 2.21 but is **advisory** — ansible-core does not
  enforce it, verified with a probe role declaring `99.0` that ran normally — and both
  it and the README now say so where they state it.

  **There is a third coupled version site, not two.** `.pre-commit-config.yaml`'s
  `rev` pins ansible-lint itself, and ansible-lint's compatibility with ansible-core
  moves. At `rev: v25.1.0` against core 2.21.4 the hook dies at import with
  `ModuleNotFoundError: No module named 'ansible.parsing.yaml.constructor'`, a module
  core has removed. **CI does not catch this**: the lint job runs `ansible-lint` from
  the lock, while the hook resolves its own copy from `rev` — so CI stays green while
  the commit gate is broken for every contributor, which is the #78 defect this hook's
  own comments describe. `rev` now tracks the lock's `ansible-lint==26.8.0`, and the
  coupling is written down beside it. Found by running `pre-commit run --all-files`,
  which the earlier CI-only evidence could not have surfaced. (#91)

- **The documented lockfile regeneration command failed on an SELinux-enforcing
  host**, which is this role's own target platform. `requirements.in` and
  `requirements-dev.in` both documented a bind mount without `:z`; without it the
  container starts and `pip-compile` reports `Path 'requirements.in' does not exist`,
  which reads as a typo rather than a denial. Measured on RHEL 9 with `getenforce`
  Enforcing. Both commands now carry `:z`, and `requirements.in` uses `podman` to
  match `requirements-dev.in`. (#91)

- **Enterprise version pins now resolve, and the default is pinned rather than
  floating.** `tasks/install.yml` built its dnf spec as
  `{{ vault_package_name }}-{{ vault_package_version }}`, but Enterprise NEVRA
  carries `+ent` in the **version** field — measured against the live
  repository, `vault-enterprise` is `2.x.y+ent-1` where Community `vault` is
  `2.x.y-1`. So pinning `2.1.1` on any Enterprise edition produced
  `vault-enterprise-…-2.1.1`, which matches nothing and fails with "no package
  available". That hit every Enterprise site, hardest where versions are pinned
  for compliance traceability. The role now appends the suffix itself rather
  than demanding operators know the convention, and **reports** the applied
  value so a pin chosen for an audit trail is still visible in the job log. The
  release field is preserved in place: `1.18.3-1` becomes `1.18.3+ent-1`, never
  `1.18.3-1+ent`, which dnf reads as release `1+ent` — the same defect through a
  different field. A dist tag survives too (`1.18.3-1.el9`). An explicit
  `+ent` is not doubled. `vault_package_version` also moves from `latest` to
  **`2.1.1`**: `latest` combined with the default `vault_package_state: present`
  means *newest at first install*, not kept current, so hosts built at different
  times run different versions and none of them ever move. `latest` remains
  accepted with that behaviour now written down. `molecule/init`'s Vault binary
  moves to 2.1.1 in the same change — it is the only scenario exercising a real
  `operator init` and unseal, and it was doing so against 1.18.5, across the 2.0
  API boundary. **BREAKING for airgap and mirror consumers:** a pin that was
  previously `latest` resolved to whatever the local repository carried, and now
  hard-fails with "no package available" if that repository does not carry
  2.1.1. Set `vault_package_version` to the version your mirror or Satellite
  content view actually has. (#62)


- **BREAKING: `vault_edition` no longer accepts `vault-enterprise` or the FIPS
  140-2 builds.** Three choices remain: `vault` (Community),
  `vault-enterprise-fips1403`, `vault-enterprise-hsm-fips1403`. The repository
  carries seven; offering the others contradicts this role's own gate, because
  `tasks/preflight/fips.yml` requires FIPS mode and its `fail_msg` cites FIPS
  **140-3** — so a non-FIPS or 140-2 build would pass the edition choice and
  fail the compliance claim. 140-2 is also the trailing line. Migration:
  `vault-enterprise` → `vault-enterprise-fips1403`, `vault-enterprise-hsm` →
  `vault-enterprise-hsm-fips1403`. (#62)


- **The `ansible-core` pin is single-sourced; `ANSIBLE_CORE_VERSION` is gone from
  CI.** #78 pinned core at five sites in `.github/workflows/ci.yml` to end the
  local/CI drift that made "verified" claims unreliable. It never reached
  `.pre-commit-config.yaml`, which went on pinning `ansible-core==2.17.8` in
  ansible-lint's `additional_dependencies` while CI verified against `2.19.13` —
  so **the hook that gates commits linted against a core two minor versions
  behind CI's**, and any rule added between the two passed locally and failed in
  CI. That is the #78 defect rebuilt in the one file its close-out did not open,
  and it is invisible from either file alone. The pin now lives in
  `requirements-dev.in` alone; CI installs it from the compiled manifest and
  carries **no version of its own**, because an env var pinning the same value
  would be a second source of truth that still reads as authoritative.
  `.pre-commit-config.yaml` remains the one necessary duplicate — `pre-commit`
  resolves `additional_dependencies` itself and cannot read a manifest — and is
  now equal to the manifest and documented as such. `PYTHON_VERSION` stays in CI
  and stays coupled: core 2.20+ requires Python >= 3.12, so `2.19.13` is a
  **ceiling imposed by Python 3.11**, not a chosen version. Raising both
  deliberately is tracked in #91. (#65, #78)


- **CI pins `ansible-core` and the Python version together.** `ansible-core` was
  installed unpinned at five sites; the #36 close-out had already identified that
  as the cause of local/CI divergence, where a "verified" claim was measured on
  one version while CI resolved another. Both values now come from one
  workflow-level `env:` block so the five sites cannot drift apart. **They are
  coupled:** `ansible-core` 2.20+ requires Python >= 3.12, so raising the core
  version without raising `PYTHON_VERSION` fails at install time with "No
  matching distribution found" — which is how the first attempt at this pin
  broke, having been set to the version a developer ran locally without checking
  what CI installs. That constraint is now written into the workflow. `2.19.13`
  is the newest core available for Python 3.11 and is what CI already resolved
  unpinned; pinning does not by itself make local and CI agree, but it makes CI's
  version known and changeable only by a reviewed commit. (#78)
- **The DNS preflight check is now a conditional gate, not warn-only.** It probed
  `getent hosts` and warned only on a non-zero rc, measuring *"did resolution
  return an answer"* rather than *"is the answer reachable"* — while
  `vault_api_addr` and `vault_cluster_addr` are both derived from that same name.
  A Debian-style `127.0.1.1` line satisfied it completely; the host converged and
  Vault then advertised an address no client or Raft peer could reach, surfacing
  at cluster-join time far from its cause. It now resolves with `getent ahosts`
  across every address family — `getent hosts` returns the first match only and
  prefers IPv6, so a loopback AAAA masked a routable A — and requires at least
  one address that is neither loopback nor link-local, the latter being what a
  failed DHCP lease leaves behind. This is a **local** resolution check: it does
  not prove a peer can resolve the name, because `nss-myhostname` answers with
  the machine's own configured addresses, so a host with a working NIC and no DNS
  record passes. The gate is armed **only when the role still needs the name to
  resolve** — when `vault_api_addr`/`vault_cluster_addr` still contain
  `ansible_fqdn`, **or** when the role is managing TLS with
  `vault_tls_source: vault_pki`, because `tasks/tls.yml` issues that certificate
  with `common_name: "{{ ansible_fqdn }}"` whatever the advertised addresses say.
  Pin both addresses explicitly and, absent PKI issuance, the role has no such
  dependency, so the check downgrades to a warning rather than failing a
  deployment it does not affect. Classification of "reachable" is delegated to
  `ansible.utils.ipaddr` rather than pattern-matched. (#79)

- **`netaddr` added to `requirements.txt`** for `ansible.utils.ipaddr`, which the
  DNS preflight gate now uses for address classification. Adding a dependency is
  the one edit Dependabot does not make, so the lock was regenerated by hand —
  in a `linux/amd64` Python 3.11 container matching CI, because
  `--generate-hashes` enumerates the wheels the resolver can see and that set is
  platform-dependent, and against the existing `requirements.txt` rather than a
  fresh path, so no pin moved behind Dependabot's back. No version changed; the
  regeneration also removed 172 duplicated `charset-normalizer` hash lines that
  were already in the lock. Version *updates* remain Dependabot's, under the
  cooldown rules in `.github/dependabot.yml`.

- Molecule now executes the real role rather than a hand-copied replica, so
  the tests exercise what ships. (#50, closes #43)
- Initialization is now a single transaction that unseals and enables audit by
  default, with `vault_auto_unseal_enabled` split out from `vault_init_unseal`
  so the boot-time key-at-rest decision is distinct from the init-time unseal
  behavior. (#51, closes #33)
- `vault.env` tightened from `0640` to `0600`. (#55)
- Galaxy namespace changed from `darkhonor` to `mpe-es`; the role is now
  referenced as `mpe-es.vault` and all README examples updated to match.
- Role description no longer advertises HA cluster support unqualified.
  Single-node is the supported path; multi-node Raft HA is labelled
  developmental. (#44)
- Placeholder hostnames in README examples now use the `closednetwork.local`
  convention shared with the sibling MPE-ES roles, replacing `*.internal.mil`
  and `*.enclave.mil`.


**BREAKING CHANGES**

- **A host whose FQDN does not resolve, or resolves only to loopback or
  link-local, now fails preflight** when the role still needs that name. All
  three populations converged before this release and produced a Vault
  advertising an address nothing could reach; the previous check warned and
  continued. The gate is armed when `vault_api_addr`/`vault_cluster_addr` are
  left at their defaults (they are templated from `ansible_fqdn`), **or** when
  the role is managing TLS (`vault_manage_tls: true`) with
  `vault_tls_source: vault_pki`, because `tasks/tls.yml` issues that
  certificate with `common_name: "{{ ansible_fqdn }}"` whatever the advertised
  addresses say. Fix the DNS record or the `/etc/hosts` entry; pinning both
  addresses downgrades the check to a warning only when PKI issuance is not also
  in play. Note the gate now also hard-fails when `getent` is absent, which is a
  broken host rather than a DNS problem — the same posture the port gate takes
  for a missing `ss`. (#79)


- **`--tags preflight` now runs the gates.** It previously matched nothing and
  reported success having done nothing. A tag-scoped job that was green may now
  go red — which is the point. (#36)

  **Historical note, superseded within this same release.** When #36 shipped,
  every *other* tag was still broken: `--tags vault|install|stig|fapolicyd` ran
  the fapolicyd phase alone and the remaining tags did nothing. **#28 repaired
  all of them** — see the Fixed entry below for the behaviour this release
  actually ships. Read the two together; #36 describes an intermediate state
  that no longer exists.
- **The TLS material gate fires under shipped defaults.** `vault_manage_tls`
  defaults to `false` and the certificate paths default under `/opt/vault/tls/`,
  which the role does not populate. A deployment that stages certificates in a
  later play or out of band passed before and now fails at preflight.
  Remediation: stage them before the role, or set `vault_manage_tls: true`
  **and** populate `vault_tls_src_cert` / `_key` / `_ca`. (#36)
- **The port gate requires `iproute`.** A missing `ss` is a hard failure, not a
  skip: degrading to a skip would silently restore the inert gate this repairs.
  Install `iproute` on minimal images. (#36)

### Fixed

- **`vault_initialize: true` under AAP destroyed the root token and every unseal
  share, and reported success.** `tasks/service.yml` captures all initialization
  secrets to the controller with `delegate_to: localhost` — by design, so the root
  token never rests on the Vault node. Under AAP the controller **is** the ephemeral
  EE job container, so on a default configuration Vault was initialized and
  unsealed, the material was written inside the pod, the job went green, and the pod
  exited. Nobody held a root token or a single unseal key, and a Vault with no
  unseal shares cannot be unsealed. The loss was unrecoverable and silent. PR #93
  documented it and three mitigations; a warning in a README is not a guard.

  The existing check asserted `vault_init_capture_dir` was set and absolute — a path
  inside the EE satisfies both, so **it passed exactly when the failure occurred**.
  It checked the string's shape, not the destination's durability. Same class as the
  `failed_when: false` port gate (#36), `restorecon` without `-F` (#83), and the
  licence gate closed in #95.

  New `tasks/init-capture-durability.yml`, included from `tasks/service.yml` inside
  the `vault_initialize` block and **before** `operator init`, resolves the backing
  filesystem with `findmnt -n -o SOURCE,FSTYPE --target` and refuses `overlay`,
  `tmpfs` and `ramfs` — or any case where `findmnt` cannot answer. Failing after
  initialization would leave a Vault initialized with keys nobody holds, which is
  the outcome being prevented, so the ordering is locked by a static guard rather
  than by task order alone.

  **The gate keys on the filesystem, not on container detection.** The issue proposed
  "containerized **and** not on a mount", but `/run/.containerenv` is podman-only and
  `/.dockerenv` is docker-only, and an AAP container group runs the EE as a **CRI-O
  pod where neither exists** — so that gate could have failed to fire in the one
  environment it was built for. The markers now only word the message. Measured
  inside a real container: an unmounted path reports `overlay` and is refused, a
  bind-mounted path reports the backing device and `xfs` and passes.

  **Accepted limit** (operator ruling, 28 Sep 2026): the fstype list catches a
  container whose root filesystem is `overlay` or `tmpfs`. A runtime using the
  **btrfs, zfs or devicemapper** storage driver presents its *ephemeral* rootfs as a
  durable fstype, and the gate passes there. Those cannot simply be added to the
  list — btrfs and zfs are legitimate durable filesystems on a real host.

  STIG coverage was **inspected**, not assumed. **V-260926 / CNTR-MK-000600**
  (CAT II, Mirantis Kubernetes Engine STIG V2R1) checks
  `docker info | grep "Storage Driver:"` and makes `*aufs` or `*btrfs` a finding — so
  the baseline forbids this case on **docker**. It does not elsewhere: podman has no
  published STIG, RGS-RKE2-STIG V2R7 has no storage-driver or snapshotter rule, the
  RHEL 8/9/10 STIGs prohibit only `cramfs` mounting and the `usb-storage` module, and
  the Container Platform SRG V2R4 has no storage-driver rule. Acceptance therefore
  rests on **measurement rather than prohibition**: podman and containerd default to
  overlay on RHEL, and overlay was measured as `mpe-ee-rhel9`'s root filesystem.
  Accepted, no follow-up filed.

  `findmnt`'s `rc` is tested explicitly, because `failed_when: false` **defines**
  `.failed` as False (#66) — without the `rc` test the gate would pass whenever
  `findmnt` was missing, which is precisely when durability is unproven.

  Covered by `tests/init-capture-durability-test.sh` (three runtime branches:
  ephemeral refused, durable accepted, `findmnt` unusable refused) and
  `tests/assert-init-capture-gate.sh` (six mutants killed: the include removed, the
  gate moved after `operator init`, the root-token capture losing `no_log`, the
  assert dropping the `rc` test, the assert dropping the fstype list, and the probe
  losing `check_mode: false`). No molecule scenario reaches this code — every
  scenario sets `vault_initialize: false` or skips `service_start`. (#94)

- **Three behavioral tests had never been run by CI.** `ci.yml` globbed
  `tests/assert-*.sh` — deliberately, with a comment recording that naming guards
  individually had already caused a new guard to go unrun — but the behavioral tests
  kept the very pattern that comment describes as the defect. Only
  `vault-unseal-test.sh` and `vault-audit-backup-test.sh` were named, so
  `render-hsm-pin-test.sh` (#41 — proves the HSM PIN never reaches `vault.hcl`, and
  therefore security-relevant), `license-state-table-test.sh` (#42/#95 — the licence
  desired-state truth table, **cited as evidence in #95 while CI never executed it**)
  and this PR's `init-capture-durability-test.sh` ran only on developer machines.

  Now globbed as `tests/*-test.sh` with the same vacuous-pass guard the static
  lineage uses: the step fails if the glob matches nothing. All five pass. Found by
  checking whether CI actually ran the new test rather than reading 23/23 as an
  answer to that question. (#94, #41, #95)

- **The AAP mount procedure was one sentence, and an operator could not act on it.**
  The #93 mitigation list said only *"Container group — a custom pod spec declaring a
  volume mounted at `vault_init_capture_dir`"*. Rewritten against the **AAP 2.6**
  documentation with the parts that decide whether the mount works: the UI path
  (Automation Execution → Infrastructure → Instance Groups → *Customize pod
  specification* → *Pod Spec Override*), AAP's default container-group pod spec, and
  the fact that the job container is named **`worker`** and runs
  `ansible-runner worker --private-data-dir=/runner` — a `volumeMounts` entry on any
  other container mounts storage into the pod but **not where the playbook writes**,
  and the material is still lost.

  Three further traps are now stated: `image:` in the override is **inert**, because
  per the 2.6 docs the EE associated with the job always overrides it; `mountPath`
  must equal `vault_init_capture_dir` exactly, since that is the path the durability
  gate resolves; and `emptyDir` is deleted with the pod while `hostPath` ties custody
  to whichever node the pod lands on. For the execution-node option, the 2.6 docs'
  requirement to run `automation-controller-service restart` after editing the
  settings file was missing entirely — without it the controller does not know about
  the new path and the job still writes into the EE.

  **Adds the encryption requirement the mount guidance was missing, which is CAT I.**
  Telling an operator to mount *a* volume without saying it must be encrypted trades
  an unrecoverable-loss defect for a data-at-rest finding on the most sensitive
  material in the system. **V-256898 / APAS-AT-000012 (CAT I)**, Ansible Automation
  Controller App Server STIG, requires the Automation Controller filesystem
  (`/var/lib/awx`) to reside on a **LUKS-encrypted volume** with FIPS-compliant
  ciphers, verified by `cryptsetup status`; **V-263600 /
  SRG-APP-000915-CTR-000310 (CAT II)**, Container Platform SRG, requires protected
  storage for cryptographic keys. Both are now cited at the mount step.

  Also records what the gate does **not** prove: the volume holding the root token
  and every unseal share is itself key-custody material. The gate proves the
  material survives, not that it is well guarded. (#94, #93)

- **`bindep.txt` was missing two hard prerequisites.** `openssl`, which
  `tasks/preflight/san.yml` has shelled out to since #85/PR #90 — so an EE built by
  `ansible-builder` from this manifest failed the SAN gate on a valid certificate —
  and `util-linux`, which provides the `findmnt` the durability gate above needs on
  the controller. (#94, #85)

- **The Enterprise licence had no absent state, so a withdrawn entitlement stayed
  in force.** `tasks/configure.yml` deployed `vault.hclic` when
  `vault_license_content` was non-empty **and** the edition was Enterprise, and
  nothing covered the complement of that condition. Clearing the variable — a
  credential withdrawal, an expiry response — left the old file on disk while
  `templates/vault.hcl.j2` went on referencing `license_path` unconditionally for
  Enterprise, so the node kept running on a licence the desired state had
  explicitly retired and the role reported success. Moving `vault_edition` to a
  Community build left the same file as unreferenced entitlement material,
  readable by the `vault` group on a host with no use for it. Both contradicted
  the documented behaviour that an empty value "deploys no license."

  The licence is now a **state**. New derived `__vault_license_desired_state`
  resolves to `present` / `absent` / `unmanaged`, and **both** licence tasks key
  off that one value rather than one condition and its hand-written negation —
  two complements drift, and the gap between them is a silent no-op, which is how
  the #41 `diff: false` guard stopped binding when #42 added a second occurrence
  of that string. New `vault_license_manage_state` (default `true`) owns the
  absent state; set it `false` when the licence is delivered out of band, since
  `vault_license_content` is empty by default and the role would otherwise delete
  a file it never wrote. Removal notifies `Restart vault` so a withdrawal lands on
  the run that caused it rather than at some unrelated future reboot (operator
  ruling, 28 Sep 2026), and the removal task deliberately carries **neither**
  `no_log` nor `diff: false` — those protect the deploy task's `content:`, while
  the removal carries only a path and is the sole attributable record that an
  entitlement was withdrawn.

  **A documentation claim was corrected in the same change.** Four places —
  `defaults/main.yml`, `templates/vault.hcl.j2`, `README.md` and this file — stated
  that Vault Enterprise **cannot start unlicensed**, and that claim was the entire
  stated justification for having no preflight licence gate. It is false for the
  expiry case: an expired licence does not block start, Vault comes up and loses
  Enterprise features until a valid one is supplied. Whether an **absent** licence
  blocks start has never been measured against a real Enterprise binary, and CI
  cannot measure it — no entitlement, no access to the paywalled RPMs. The role no
  longer delegates the alarm to the service. On an HSM build the stakes are higher
  still: the PKCS#11 seal is an Enterprise feature, so an unlicensed HSM node may
  come up running but unable to auto-unseal.

  Covered by `tests/license-state-table-test.sh` (a ten-case truth table that
  loads `vars/main.yml` and evaluates the **real** expression rather than a
  transcription of it, verified identical on ansible-core 2.19.13/Python 3.11 —
  what CI runs — and 2.21.4, the core #91 targets), by seven new assertions in
  `tests/assert-configure-gates-the-render.sh`, and by three transition cases in
  `molecule/hsm/verify.yml`. No molecule scenario could have caught this: each
  scenario fixes one licence posture in `molecule.yml`, so no container run ever
  transitions between them, which is how the defect survived a green 18-job
  matrix.

- **The PKCS#11 seal could be rendered for a binary that cannot provide it.**
  `templates/vault.hcl.j2` gated the `seal "pkcs11"` stanza on
  `vault_hsm_enabled` **alone** — grepped `tasks/` and `templates/`, nothing
  anywhere correlated the seal with `vault_edition`. So `vault_hsm_enabled: true`
  against the default Community binary rendered a PKCS#11 seal into `vault.hcl`,
  the role reported success, and the service failed opaquely at start: the same
  late-failure-after-mutation class as #85 and #28. A new
  `tasks/preflight/edition.yml` asserts the contract, and it is enforced at
  **two** surfaces rather than one. `tasks/main.yml` tags `configure.yml`
  separately from `preflight.yml` and dynamic `include_tasks` do not propagate
  tags, so a `--tags configure` or `--skip-tags preflight` run reaches the render
  without ever executing a preflight-only gate — and all three converge molecule
  scenarios take exactly that path. `molecule/hsm` enabled HSM on the Community
  default and passed only because of that skip, so CI was exercising the invalid
  combination. `tasks/configure.yml` now includes the same gate before the
  render, following the #41 precedent recorded at its own `:9-15`. (#62)


- **Tag-scoped runs executed almost nothing and reported success.**
  `include_tasks` does not propagate its own tags to the tasks in the included
  file — only `import_tasks` does — and nine of the ten includes in
  `tasks/main.yml` carried `tags:` with no `apply:` block. A tag therefore
  selected the **include**, which ran and made the output look right, and then
  executed **none of its tasks**. Measured on a live host before the fix:
  `--tags configure` ran exactly three tasks — `Gathering Facts`, argument-spec
  validation, and `Include Vault configuration tasks` — and reported
  `ok=3 changed=0 failed=0`. A green run that configured nothing. `--tags stig`
  included `stig.yml` and then ran only the fapolicyd phase, which was the sole
  include already carrying `apply:`; an operator hardening a DoD host that way
  got a successful play and zero hardening. Every include now applies its own
  tags. After the fix, on the same host: `--tags configure` `ok=5`,
  `--tags stig` `ok=16`, `--tags install` `ok=18`, `--tags preflight` `ok=47`,
  `--tags vault` `ok=88`, all `changed=0 failed=0`, and `--tags tls` correctly
  runs nothing while `vault_manage_tls` is false because the `when:` gates the
  include itself. (#28)

  Mirroring is what the older warning in `tasks/preflight.yml` cautioned
  against — it said mirroring both tags would make `--tags vault` "a run that
  looks like it worked." That was true only of the **partial** state: the trap
  was the other nine includes being broken, not the mirroring. `preflight.yml`
  needs no second-level change, which was **measured** with a throwaway
  two-level role rather than reasoned about: an outer `apply:` propagates
  *through* a nested include into its tasks, so `main.yml`'s
  `apply: [vault, preflight]` reaches the gates even though `preflight.yml`'s
  own `apply:` names only `[preflight]`. Confirmed live — `--tags vault` runs
  15 gate tasks. Tags accumulate down the chain.

- **The FIPS preflight probe crashed instead of asserting when the sysctl was
  absent or unreadable.** `tasks/preflight/fips.yml` read
  `/proc/sys/crypto/fips_enabled` with a bare `slurp` and no `failed_when`, so a
  kernel built without `CONFIG_CRYPTO_FIPS` — or a container with a masked
  `/proc` — killed the play at the **probe** with
  `File not found: /proc/sys/crypto/fips_enabled`. The assert below it, and its
  remediation text, were unreachable on exactly the hosts that needed them: the
  operator got a module error instead of an instruction. Same defect class #36
  repaired for chrony, whose branch structure this copies.
  **The causes are now reported separately, because they are different findings
  for SC-13:** FIPS off (enable and reboot), sysctl absent (*unobservable*, which
  is explicitly **not** the same as disabled), sysctl unreadable (a privilege
  problem — use `become: true`), a readable path that returned nothing, and a
  value that is neither `1` nor `0` (reported unverified, never assumed off).
  Discrimination is on `content is defined`, never on `.failed` — `failed_when:
  false` *defines* `.failed` as `False`, measured again here, and keying on it
  would be a tautology. Not keyed on size either: procfs reports `st_size` 0 for
  this file even when it reads as `1`. (#66)

- **Facts are now read through `ansible_facts[...]`, so the role survives the
  removal of `INJECT_FACTS_AS_VARS`.** That setting is what makes `ansible_fqdn`
  exist alongside `ansible_facts['fqdn']`; its default-`True` behaviour is
  deprecated and slated for removal. Measured with injection disabled, the role
  did not merely fail a gate — it died on its **first task**, because
  `meta/argument_specs.yml` embedded `{{ ansible_fqdn }}` in a default and
  argument-spec validation could not resolve it. Blast radius was total, and CI
  installed `ansible-core` unpinned, so the break would have landed on a
  scheduled run with no commit to blame. Converted across `defaults/`, `vars/`,
  `meta/`, `tasks/` and the molecule scenarios; `main` emitted 16 deprecation
  warnings on a preflight run and now emits none. Verified on live hardware with
  `ANSIBLE_INJECT_FACT_VARS=False`: full converge `ok=87 changed=0 failed=0`,
  byte-identical to the run with injection on. (#78)

- **The molecule fixtures and the container-free preflight harness overrode facts
  in a way that silently stopped working.** They set `ansible_fqdn:`/`ansible_distribution:` as task vars
  (precedence 21 beats host facts 15) to drive per-case behaviour. Once the gates
  read `ansible_facts[...]`, those overrides no longer reach them and each case
  would have exercised the container's real values while still claiming to test a
  fixture. Three candidate replacements were measured rather than assumed:
  overriding `ansible_facts` in `vars:` self-references and dies with "Recursive
  loop detected"; replacing the whole dict loses every other fact
  (`os_family` came back empty); and `set_fact` is host-global, so cases leak into
  each other. The working form snapshots the real facts once into a plain var and
  rebuilds per include — `ansible_facts: "{{ __real_facts | combine({...}) }}"` —
  which is scoped, leak-free and preserves untouched facts. Proven with a
  three-case probe where the third case, which overrides nothing, still sees the
  real value. `tests/local-preflight-harness/run.yml` drives eighteen DNS cases
  the same way and needed the same treatment; CI caught it because the guard's
  first version did not scan `tests/`, which it now does. (#78)

- **The common parent `/opt/vault` was never asserted on, so a STIG-hardened host
  could not start Vault.** The role created and enforced `vault_data_dir`,
  `vault_tls_dir`, `vault_log_dir`, `vault_config_dir` and `vault_backup_dir` — but
  nothing owned the directory that *holds* the first two. STIG mandates `umask 077`,
  and on the default path (`vault_manage_tls: false`) `tasks/preflight/tls.yml`
  instructs the operator to stage TLS material at `vault_tls_dir`; their
  `mkdir -p /opt/vault/tls` therefore creates `/opt/vault` as `0700 root:root`. Both
  children then converged correctly and the service account still could not
  **traverse** to reach them, dying on `stat /opt/vault/data/vault.db: permission
  denied`. All twelve preflight gates passed and 78 tasks converged first, so the
  host was fully mutated — package installed, config written, STIG hardening
  applied, firewall opened — before it failed. Now managed as `vault_root_dir`
  (`root:vault`, `vault_root_dir_mode` `0750`), ordered **before** its children so
  the parent is posture-correct before anything is created inside it. Fresh installs
  were never affected: `ansible.builtin.file` propagates owner *and* mode to
  implicitly created parents, so this required `/opt/vault` to pre-exist
  restrictively — which following the role's own staging instruction on a STIG host
  reliably produces. Found on live hardware (Rocky 9.8, FIPS, SELinux enforcing);
  containers never reproduced it because nothing pre-created the path. Locked by
  `tests/assert-vault-root-dir-managed.sh`, which derives the parent/child
  relationship from the real variables rather than a literal, so repointing a child
  fails the guard instead of passing vacuously.

- **`restorecon` ran without `-F`, so the declared `seuser` was never enforced —
  and the task reported success.** `vars/main.yml` states the intent outright
  ("RPM sets `/opt/vault/*` to `unconfined_u:object_r:usr_t` — we enforce
  `system_u`"). It did not. `restorecon` without `-F` repairs only the **type**,
  never the SELinux **user**; the type already matched, so it found nothing to do,
  printed nothing and exited 0 — and `changed_when: stdout | length > 0` read that
  as a clean no-op. Measured on a live host: `/opt/vault` and everything beneath it
  sat at `unconfined_u` through a full converge, while `/etc/vault.d` masked the gap
  because *its* type differed (`etc_t`), forcing a relabel that carried the user
  along. The command now passes `-RFv`. This is the "derive from the authority, not
  the projection" class: the task measured type convergence while claiming seuser
  convergence, and its success oracle could not fail. Locked by
  `tests/assert-restorecon-forces-seuser.sh`; both new guards are mutation-proven by
  `tests/assert-parent-dir-and-seuser-mutations.sh` (13 kills, 5 accepted refactors).
- **Operator-staged TLS material was never made readable by the Vault service.**
  `vault_manage_tls: false` is the role default and a documented path — preflight
  instructs the operator to stage the certificate, key and CA — but the only code
  setting ownership on them lived in `tasks/tls.yml`, which `tasks/main.yml` gates
  on `vault_manage_tls`. On the default path that file never ran, so a host
  converged cleanly and then failed at service start because `vault` could not
  read its own private key. `tasks/system.yml` now converges the trio to
  `root:vault 0640`, the same posture it already applied unconditionally to
  `/opt/vault/tls` itself. Bounded deliberately: only direct children of
  `vault_tls_dir` are touched, and symlinks, hardlinks and non-regular files are
  left alone — an operator may legitimately point `vault_tls_ca_file` at a shared
  system anchor, certmonger/certbot material is normally a link to material
  outside the directory, a hardlink shares its inode with such material, and a
  directory left where a certificate was expected would otherwise abort the run
  after the package phase. Every excluded case is reported with its cause,
  including a path that cannot be inspected at all, rather than silently skipped;
  proving such material is *readable* remains #69. (#77)
- **The API port-availability assert could never fail.** `wait_for` with
  `failed_when: false` forces the result's `failed` key to False, so the assert
  was a tautology and an occupied port surfaced as an opaque Vault
  service-start error. The gate now identifies the port's listener and passes
  only when the port is free or already held by the Vault service itself —
  decided by systemd cgroup, not process name, since any process may be named
  `vault`. A listener with no attributable PID fails closed. (#36)
- **A missing `chronyc` crashed the task instead of failing the assert**, so
  the remediation text was never reached. Presence is now detected first, and
  a stopped `chronyd`, an unrecognised exit code and an unsynchronised clock
  each carry their own message. (#36)
- **firewalld was required even when `vault_manage_firewall: false`** — the
  feature toggle did not reach preflight. It now does, and a host with no
  firewalld package is told that, rather than to start a service it lacks.
  (#36)
- **The RHSM gate rejected every compatible EL distribution** for a dependency
  the role does not have: under the `hashicorp` and `mirror` sources
  `tasks/repo.yml` deploys a repo file with HashiCorp's GPG key and needs no
  subscription. (Under `satellite` it branches: it writes no repo file, removes
  any role-written one, and skips the key import.) Registration is now checked
  only when Vault is sourced from Satellite. Rocky, AlmaLinux, CentOS Stream
  and Oracle Linux pass. (#36)


- Vault auto-unseal repaired: the service now runs as root, exits honestly
  rather than reporting success on failure, and uses a hardened tokens path.
  (#49, closes #30)
- Audit backups are now root-only, and the retention variable is correctly
  wired. (#46, closes #32)

### Documentation

- **An AAP compliance checklist that was measured against the default supported
  Execution Environment, replacing advice that assumed a custom one.** The
  previous "Execution Environment (AAP)" section told operators to "ensure your
  Execution Environment includes" the three manifests — useless guidance for the
  common case of running on Red Hat's default `ee-supported` image, which the
  operator does not build and cannot edit, and which never reads `bindep.txt` at
  all. Everything is now measured against
  `registry.redhat.io/ansible-automation-platform-27/ee-supported-rhel9`, with
  the verification commands included so it can be re-measured when the image
  changes. **Leading the section: running with `vault_initialize: true` from a
  default AAP job destroys the root token and every unseal share.** The role
  captures them with `delegate_to: localhost` at `tasks/service.yml:141-178`,
  which under AAP is the ephemeral EE job container — Vault comes up initialized
  and unsealed, the job reports success, and nobody holds a root token or a
  single unseal key. The `service.yml:46` gate cannot catch it, because a path
  inside the EE is both set and absolute. Three mitigations are documented. The
  two that keep initialization in AAP each turn on an explicit host-to-container
  mount — a container-group pod spec, or an execution node with the directory
  listed under **Paths to expose to isolated jobs**
  (`AWX_ISOLATION_SHOW_PATHS`). The third avoids the mount entirely by not
  initializing from AAP, which is the only option not contingent on a mount
  being configured correctly.
  **Choosing an execution node is not by itself a mitigation** — mesh nodes run
  jobs through `ansible-runner` under Podman isolation exactly as container
  groups do, so the host's disk is invisible to the job unless a path is exposed.
  The section now leads with **`mpe-es/mpe-ee-rhel9`**, the MPE execution
  environment, which satisfies every collection requirement this role declares —
  measured on a built image: ansible-core 2.21.4 on Python 3.12.13,
  `community.general` 13.2.0, `community.hashi_vault` 7.1.0, `ansible.posix`
  2.1.0, `ansible.utils` 6.0.3, `openssl` 3.5.5, `netaddr` 1.3.0. Two things that
  does **not** change, both stated explicitly: it is still an ephemeral job
  container, so the initialization warning above applies unchanged; and CI still
  verifies Python 3.11 / ansible-core 2.19.13 while that EE runs 3.12.13 /
  2.21.4, so a green CI run and a green AAP job are evidence about different
  runtimes (#87, #91). The remaining checklist is scoped to the stock supported
  EE: `community.general` (required — `sefcontext` is on by default and
  the EE ships 46 collections with **none** in the `community` namespace) and,
  conditionally, `community.hashi_vault` plus `hvac` on the managed host; a
  `collections/requirements.yml` **in the consuming AAP project**, since
  automation controller discovers project collections only at that path and does
  not read this role's top-level `requirements.yml`; a Galaxy credential
  alongside it, which changes nothing on its own; and
  `policycoreutils-python-utils` on the target. `ansible.posix` 2.2.2,
  `ansible.utils` 6.1.0, `netaddr` 1.3.0 and `openssl` 3.5.5 are already present
  and need nothing. The section also records that the default EE runs **Python
  3.12.14 / ansible-core 2.16.19** while CI verifies **3.11 / 2.19.13**, that
  `meta/main.yml` declares a `2.17` floor the EE is below, and that
  `min_ansible_version` is **advisory and unenforced** — verified with a probe
  role declaring `99.0` that executed normally — so the shortfall is silent.

- **The collections table listed three of the four collections the role
  requires.** `community.general` was absent from the README while
  `requirements.yml` declared it and `tasks/system.yml` called
  `community.general.sefcontext` on a default-enabled path. The table now also
  states that `community.hashi_vault` is used **only** under
  `vault_tls_source: vault_pki`, rather than implying it is needed for every
  deployment.

- **Removed a stale claim that SAN correctness is unvalidated.** The Requirements
  section still said a certificate missing the `127.0.0.1` IP SAN "passes
  preflight and then breaks init and unseal at service start", contradicting the
  SAN gate documented in the same file since #85 shipped.


- **The README's controller-Python claim now matches what CI tests.** It advertised
  `>= 3.10` — a correct derivation from the ansible-core 2.17 floor, but one
  nothing verified, since CI installs 3.11 only. Pinning the Python version (#78)
  turned that from incidental into explicit and made the untested claim visible.
  The entry now states 3.11, notes that core 2.20+ requires Python 3.12+ so the
  controller's Python and core version move together, and separates the managed
  host's Python (EL platform Python, 3.9 on RHEL/Rocky 9) which is a different
  axis entirely. Same "reconcile the README with what is actually enforced" class
  as #36, on a new axis. (#78)

- **Documented that pipelining is a hard requirement on fapolicyd-enforcing
  hosts.** This role targets STIG-hardened RHEL-family systems, where fapolicyd
  enforcing is itself a STIG requirement (RHEL-09-433010/433015) and where the
  role's own trust phase supports RHEL-09-433016 — yet on exactly those hosts
  Ansible could not reach the target at all. The shipped fapolicyd policy denies
  opening untrusted files typed `%languages`; Ansible's `AnsiballZ_<module>.py`
  carries a `#!/usr/bin/python3` shebang, is generated at runtime and so is
  absent from the rpmdb-backed trust database, and the open is denied with
  `[Errno 1] Operation not permitted` — during `gather_facts`, before the role's
  first task, and potentially with **no audit record at all** (`ausearch -m AVC`
  and `-m FANOTIFY` both empty). It presents as a file-permission bug and is not
  one. README now documents the symptom verbatim so it is searchable, both
  control-node levers (`ansible_pipelining: true` in inventory, or
  `[ssh_connection] pipelining = True`), and why trusting `~/.ansible/tmp`
  instead is the wrong repair — that disables the very control the fapolicyd
  phase exists to support. Also records why **no preflight gate can cover this**:
  detecting the condition requires running a module, and the condition is that no
  module can run; the failure additionally precedes role entry, so no gate could
  fire in any ordering. No `ansible.cfg` is shipped with the role — a role
  directory is never on Ansible's config search path (`ANSIBLE_CONFIG` →
  `./ansible.cfg` → `~/.ansible.cfg` → `/etc/ansible/ansible.cfg`), so one would
  be inert once installed from Galaxy and would merely look like coverage. Found
  on live hardware; containers cannot reproduce it because they do not run
  fapolicyd. Documentation only — no behaviour change.
- Added a **Known Limitations** section covering developmental multi-node HA
  (#44), the silent no-op on tag-scoped runs (#28 — since repaired, and that
  limitation entry replaced by a per-tag reference table), the preflight gaps
  (#36 — since repaired and removed), and the tracked functional gaps
  (#35, #39, #40, #42, #45).
- Requirements now document every prerequisite `tasks/preflight.yml` actually
  hard-fails on — FIPS mode, SELinux enforcing, chrony synchronization,
  firewalld running, and RHSM registration — none of which were previously
  listed. **Superseded below:** the gates it described as broken are now
  repaired, and the table has been rebuilt with a "fires when" column. (#36)
- Corrected the "or compatible EL distribution" platform claim: the RHSM gate
  structurally rejects Rocky, AlmaLinux and CentOS Stream today.
  **Superseded below:** compatible EL distributions now pass. (#36)
- HA example playbook now states plainly that running it unchanged across
  three hosts produces three independent Vaults, not one Raft cluster. (#44)

### Removed
- `vault_log_file_mode` from `vars/main.yml` — defined but never consumed by
  any task or template. (#37)

### Security
- **Release workflow: no expression is interpolated into a shell script.**
  `release.yml` interpolated `${{ github.event.inputs.tag || github.ref_name }}`
  directly into a `run:` script in the job that holds `GALAXY_API_KEY`, so a
  crafted tag value from anyone able to dispatch the workflow (write access)
  would execute as shell. Every value now reaches the scripts through `env:`
  and is quoted, including the Galaxy API key, which is no longer written into
  the generated script; it still reaches `ansible-galaxy` on argv because
  `role import` only accepts `--api-key`. The job also validates the tag as
  `vX.Y.Z` before checkout and checks out `refs/tags/<tag>` for a dispatch,
  so the input cannot select an arbitrary branch or commit while the secret is
  in scope. Found by adopting actionlint.
- **Shamir unseal shares moved off the command-line argument vector.** Both
  unseal paths passed each share as a CLI argument, which `auditd` records in
  `execve` argv on any STIG-baseline RHEL host; `no_log` suppresses Ansible's
  output but not the host audit trail. The init-time path now uses
  `POST /v1/sys/unseal` and carries the share in the HTTP request body; the
  boot-time path pipes the key through stdin using the `-` sentinel. Severity
  HIGH. (#54, closes #31)
- **PKCS#11 HSM seal PIN moved out of plaintext `vault.hcl` and out of
  `--diff` output.** The PIN is now delivered through `VAULT_HSM_PIN` in
  `/etc/vault.d/vault.env`, read by the packaged unit's `EnvironmentFile=`.
  Adds fail-closed validation of the value, a drop-in-aware delivery check so a
  host whose unit will not load `vault.env` fails loudly instead of silently
  failing to unseal, `no_log` on the variable in `argument_specs`, and
  `diff: false` on the env-file render. (#55, closes #41)
- **Least-privilege ownership.** The `vault` service account no longer owns,
  with write, the artifacts that define its own security posture. `vault.hcl`
  is `root:vault 0640`, `vault.env` is `root:root 0600`, the TLS certificate,
  key, and CA are `root:vault 0640`, and `/opt/vault/tls` is `root:vault 0750`.
  Root-owning the directory is the load-bearing part: write access to a
  directory permits unlink and replace regardless of file ownership.
  `/opt/vault/data` and `/var/log/vault` deliberately remain `vault:vault`.
  (#56, closes #38)
- Least-privilege `GITHUB_TOKEN` scope declared on the CI and release
  workflows. Both default to `contents: read` at workflow level, inherited by
  every job; the security-scan job additionally declares
  `security-events: write`, the scope the (still-commented) SARIF upload will
  require once the repository is public and Advanced Security is available.
  Resolves `actions/missing-workflow-permissions`. This matters specifically
  because fork pull requests will run CI once the repository is public.

### Dependencies
- Bump certifi from 2026.2.25 to 2026.4.22 (#3)
- Bump idna from 3.11 to 3.13 (#4)
- Bump urllib3 from 2.6.3 to 2.7.0 (#5)
- Bump requests from 2.33.1 to 2.34.2 (#8)
- Bump idna from 3.13 to 3.18 (#13)
- Bump certifi from 2026.4.22 to 2026.6.17 (#15)
- Bump charset-normalizer from 3.4.7 to 3.4.9 (#23)
- Bump certifi from 2026.6.17 to 2026.7.22 (#27)
- Bump aquasecurity/trivy-action from 0.35.0 to 0.36.0 (#2)
- Bump actions/checkout from 6.0.2 to 7.0.0 (#14)
- Bump actions/checkout from 7.0.0 to 7.0.1 (#25)
- Bump actions/setup-python from 6.2.0 to 6.3.0 (#16)
- Bump actions/setup-python from 6.3.0 to 7.0.0 (#26)

[Unreleased]: https://github.com/mpe-es/ansible-role-vault/commits/main
