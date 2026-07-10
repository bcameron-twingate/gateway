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

### 2. Install the sudoers pattern lock

The admin account is authorized for **user management only** — never full root.
This bounds the blast radius of a compromised gateway to auditable,
pattern-locked user-management calls rather than root everywhere.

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
          mode: keep            # or "drop" for ephemeral accounts
          groups: [sudo]
```

With the block above, a connection from an `Engineering` member creates (keep)
the identity-derived account on first connect, adds it to `sudo`, and leaves it in
place. Switch `mode` to `drop` to remove the account when the last session ends,
with orphans reconciled by the periodic sweep.

## Metrics

When provisioning is configured, the gateway exposes:

| Metric | Meaning |
|---|---|
| `ssh_provisioned_users_total` | Host-user creations (or reuse of an existing managed user) |
| `ssh_provisioned_users_removed_total` | Drop-mode users removed at last-session end |
| `ssh_provisioning_sweep_removed_total` | Orphaned managed users removed by the reconciliation sweep |
| `ssh_provisioning_errors_total` | Provisioning operations that failed |
