<!--
Copyright (c) Twingate Inc.
SPDX-License-Identifier: MPL-2.0
-->

# SSH JIT Host-User Provisioning

Just-in-time (JIT) host-user provisioning creates the OS account a user connects
as **at connection time**, derived from their real identity, so SSH sessions are
attributed to the person (`bcameron@twingate.com` → `bcameron-twingate-com`)
rather than a shared login. It is **agentless**: the gateway opens a short admin
SSH session to the target and runs `useradd`/`usermod`/`userdel` there — there is
no software to install on the target host.

This is an **opt-in** enhancement. With no `provisioning` block configured, the
gateway connects using existing accounts exactly as before.

## How it works

1. The access policy resolves the connection's identity and target to a persona
   (which selects the command controls).
2. If the matched policy has a `provisioning` block, the gateway dials the target
   as the sudoers-locked admin principal (default `gateway-admin`), ensures the
   identity-derived OS user exists (creating it or reconciling its group
   membership), then closes that admin session.
3. The normal session proceeds, connecting as the provisioned user.
4. On session end: `keep` mode does nothing; `drop` mode refcounts and removes
   the user when the last session for that identity+target ends.

The admin account authenticates with the same short-TTL CA certificate mechanism
as a normal upstream session — no passwords or stored keys on the target.

### Modes

- **`keep` (default):** create-if-missing, never delete. Achieves SIEM
  attribution (real identity in `auth.log` and file ownership) with near-zero
  standing risk — the account has no password and no `authorized_keys`, and access
  is only via short-TTL CA certs.
- **`drop` (opt-in):** ephemeral accounts. Uses a deterministic UID derived from
  the identity (stable across gateways and restarts, avoiding the UID-reuse
  hazard) and a reconciliation sweep that removes users left orphaned by a crashed
  gateway.

## Operator bootstrap

The gateway does **not** create the admin account or the marker group itself —
those are provisioned once by the operator so misconfiguration fails loudly. Run
the following on each target host before enabling provisioning.

### Prerequisites

The target's `sshd` must already trust the gateway's user CA — the same
`TrustedUserCAKeys` configuration required for normal gateway SSH sessions. JIT
provisioning adds no new trust: the admin certificate is signed by the same CA.

### 1. Create the admin login account

The gateway connects as the principal named in
`ssh.access.provisioning.adminUser` (default `gateway-admin`). It must exist as a
real local account so the CA certificate's principal maps to a login. It needs
**no password and no `authorized_keys`**.

```bash
sudo useradd --create-home --shell /bin/bash gateway-admin
sudo passwd --lock gateway-admin      # no password login
```

If the target uses `AuthorizedPrincipalsFile` rather than username-matched
principals, add `gateway-admin` to that principals file for the account.

### 2. Install the sudoers rule

The admin account is authorized to run only the three user-management binaries:

```text
# /etc/sudoers.d/gateway-admin  (mode 0440, root:root)
gateway-admin ALL=(root) NOPASSWD: /usr/sbin/useradd *, /usr/sbin/userdel *, /usr/sbin/usermod *
```

Install and validate it:

```bash
sudo install -m 0440 -o root -g root /dev/stdin /etc/sudoers.d/gateway-admin <<'EOF'
gateway-admin ALL=(root) NOPASSWD: /usr/sbin/useradd *, /usr/sbin/userdel *, /usr/sbin/usermod *
EOF
sudo visudo -cf /etc/sudoers.d/gateway-admin   # must print "parsed OK"
```

> The gateway always invokes the absolute binary paths (`/usr/sbin/useradd`, …)
> so every command it runs stays inside this sudoers rule. On distros where these
> binaries live elsewhere, adjust both the sudoers paths and confirm they match.

**Blast-radius caveat — be precise about what this bounds.** The `*` wildcard
matches *any arguments*, and `useradd`/`usermod` run as root are themselves a
root-escalation path — e.g. `useradd -o -u 0 …` creates a second UID-0 account and
`usermod -aG sudo …` grants root-equivalent membership. So the sudoers rule
constrains a compromised gateway (or a leaked `gateway-admin` cert) to the
*user-management binaries* and gives you an auditable sudo trail, but it does
**not** reduce the ceiling below root. The gateway's own code never builds such
commands, and the only attacker-influenced value (the derived username) is
charset-validated, so this is not reachable through the gateway — it is the
residual risk of the admin principal itself. Treat the `gateway-admin` CA-signing
key as high-value, keep cert TTLs short, and for a hard bound replace the wildcard
with a root-owned wrapper script that rejects UID/GID 0, `-o`/`-p`, and privileged
`-G` targets (a planned hardening; see the fork's Session 9 review notes).

### 3. Create the marker group (drop mode only)

`drop` mode tags every ephemeral user with a marker group so the reconciliation
sweep can find and remove orphans. The group is **not** created by the gateway
(the sudoers lock intentionally excludes `groupadd`), so create it once up front:

```bash
sudo groupadd --system twingate-managed
```

`keep` mode never deletes users and does not use the marker group, so this step
can be skipped on targets that only use `keep`.

### 4. Ensure policy groups exist

`provisioning.groups` grants real OS privilege by adding the provisioned user to
existing groups (e.g. `sudo`, `docker`). Those groups must already exist on the
target — the gateway does not create them. This is the composition point with the
SSH command controls: group membership is the actual Unix privilege, and the
command controls are defense-in-depth on top of it.

### 5. Verify

From a host with a gateway-signed cert for `gateway-admin`:

```bash
# The admin account can manage users but cannot get a root shell:
sudo -l -U gateway-admin        # lists only useradd/userdel/usermod
sudo /usr/sbin/useradd --help   # succeeds (NOPASSWD)
sudo bash                       # must be denied
```

After enabling provisioning and connecting through the gateway, confirm
attribution on the target:

```bash
getent passwd bcameron-twingate-com            # account exists
grep bcameron-twingate-com /var/log/auth.log   # real identity in the log
getent group twingate-managed                  # drop mode: account is tagged
```

## Configuration

```yaml
ssh:
  access:
    # Gateway-wide provisioning settings (all optional; defaults shown).
    provisioning:
      adminUser: gateway-admin
      markerGroup: twingate-managed
      shell: /bin/bash
      uidMin: 900000
      uidMax: 999999
      sweepInterval: 15m       # negative disables the reconciliation sweep
    policies:
      - name: engineers
        match:
          groups: [Engineering]
        osUsers:
          - name: ubuntu
        defaultOsUser: ubuntu
        # Per-policy opt-in: absent block = connect as the resolved persona
        # using existing accounts (no provisioning).
        provisioning:
          mode: keep                    # or "drop" for ephemeral accounts
          groups: [sudo]
          allowPrivilegedGroups: true   # required to grant sudo/docker/wheel/…
```

With the block above, a connection from an `Engineering` member creates (keep)
the identity-derived account on first connect, adds it to `sudo`, and leaves it in
place. Switch `mode` to `drop` to remove the account when the last session ends,
with orphans reconciled by the periodic sweep.

`groups` that confer root-equivalent access (`sudo`, `docker`, `wheel`, `root`,
`lxd`, `adm`, `shadow`, `disk`) are **rejected at config load** unless the policy
also sets `allowPrivilegedGroups: true`. This forces a deliberate acknowledgement
so a typo or an over-broad `match` cannot silently hand out root. Group membership
is only ever *added* (`usermod --append`); removing a group from `groups` does not
revoke it from already-provisioned accounts.

## Security model & residual risks

- **Managed-ownership guard.** Every gateway-created account is stamped with a
  managed marker in its GECOS field. The gateway only ever modifies or removes an
  account that carries this marker, so a derived username that collides with a
  pre-existing system/service account (e.g. a bare-username IdP producing `deploy`
  or `jenkins`) is **refused loudly** rather than silently adopted, escalated, or
  deleted.
- **Sweep is doubly guarded.** The reconciliation sweep removes an account only
  when it is in the marker group **and** its UID is inside `[uidMin, uidMax]`
  **and** it has no live processes. A marker group that is mis-scoped or that a
  human is accidentally added to therefore cannot cause the sweep to delete real
  accounts. Deletion uses `userdel --remove` **without** `--force`, so the kernel
  refuses to remove a user with running processes as a final backstop.
- **HA (multiple gateways per target).** Refcounts are per-process, but deletion
  consults the target — the only shared source of truth — for live processes
  before removing a user, and `userdel` (no `--force`) refuses an in-use account.
  Deterministic UIDs mean a re-created account is the *same* identity, so the
  residual HA risk is bounded to session disruption, not cross-identity file
  access. Crash orphans on a target are reconciled the first time that target sees
  a new drop-mode session (kicked immediately, and again on the periodic tick);
  targets never reused after a crash are not swept but hold no active session.
- **UID collisions (drop mode).** Deterministic UIDs are hashed into a finite
  range, so two identities can collide (birthday bound). The provisioner treats the
  derived UID as a *preferred* value and probes for the next free UID in range on
  collision — preserving availability at the cost of determinism for the colliding
  identity, and never reusing a UID owned by a different account. Size `uidMin`/
  `uidMax` for well above your expected identity count (the default range holds
  100 000 UIDs).
- **`keep` mode grows `/etc/passwd`.** `keep` never deletes, so every identity that
  ever connects leaves a permanent account on each target it reached. This is by
  design (durable attribution); on long-lived hosts with high identity churn,
  monitor account growth and prune out-of-band if needed.
- **Admin-connection cost.** Each provisioning operation opens a fresh admin SSH
  session (and a CA cert mint); there is no pooling yet, so a burst of new
  connections drives a proportional burst of admin sessions to the target.

## Metrics

When provisioning is configured, the gateway exposes:

| Metric | Meaning |
|---|---|
| `ssh_provisioned_users_total` | Host-user creations (or reuse of an existing managed user) |
| `ssh_provisioned_users_removed_total` | Drop-mode users removed at last-session end |
| `ssh_provisioning_sweep_removed_total` | Orphaned managed users removed by the reconciliation sweep |
| `ssh_provisioning_errors_total` | Provisioning operations that failed |
