# eCitadel 2026 Runbook - Fedora 43

> Operational runbook for the **Fedora 43** host I defended at **eCitadel 2026**.

This runbook is the execution guide for the Fedora-specific scripts in this repository (`bootstrap-fedora.sh`, `triage-linux.sh`, `harden-fedora.sh`, `watchdog-linux.sh`). It documents the order they run in, the purpose of each phase, and the scoring-safety guardrails that keep hardening from costing points.

> **Scope:** I wrote the bootstrap/triage/harden/watchdog scripts in this repo to give the team a consistent starting point across the different operating systems in our environment. This runbook covers the Fedora box I personally defended during the round. Scored service details (IP, ports) are intentionally left as placeholders fill them in from the scoreboard at round start rather than assuming.

---

## Table of Contents

1. [Operating Principle](#operating-principle)
2. [Order of Operations](#order-of-operations)
3. [Phase 1 - Bootstrap](#phase-1--bootstrap)
4. [Phase 2 - Triage (Clean Baseline)](#phase-2--triage-clean-baseline)
5. [Phase 3 - Harden](#phase-3--harden)
6. [Phase 4 - Watchdog](#phase-4--watchdog)
7. [Phase 5 - Monitor and Re-Triage](#phase-5--monitor-and-re-triage)
8. [SSH Cipher/MAC Caveat](#ssh-ciphermac-caveat)
9. [Scoring-Safety Rules](#scoring-safety-rules)
10. [Alert and Log Locations](#alert-and-log-locations)
11. [Quick Reference](#quick-reference)

---

## Operating Principle

Keep every **scored service** on this box responding to the scoring engine for the full 6-hour round. Hardening exists to protect those services from the red team never to break them yourself. Every change in this runbook is reversible, dry-run-previewed, or paired with a verification step for exactly that reason.

>  Confirm which ports/services are scored from the scoreboard **before** touching the firewall or disabling anything. On Fedora 43 the scored service is whatever the scoreboard says it is do not assume from `ss` output alone.

---

## Order of Operations

Run this sequence as soon as the 6-hour window opens. Roughly 10–15 minutes end to end.

| Phase | Script | Purpose |
|---|---|---|
| 1. Bootstrap | `bootstrap-fedora.sh` | Install tools, stage scripts under `~/.rrintel/bin` |
| 2. Triage | `triage-linux.sh` | Capture a clean baseline **before** any changes |
| 3. Harden | `harden-fedora.sh` | Apply hardening (11 sections + SELinux), dry-run first |
| 4. Watchdog | `watchdog-linux.sh` | Continuous background monitoring for the full round |
| 5. Monitor | `ALERTS.log` + `--compare` | Watch alerts, re-triage after red team activity |

>  **Triage before hardening.** The baseline is only useful if it captures the machine's clean pre-change state.

---

## Phase 1 - Bootstrap

Installs tooling and stages the rest of the scripts into `~/.rrintel/bin`.

```bash
sudo bash bootstrap/bootstrap-fedora.sh
```

Let it finish completely before continuing later phases call scripts from the staged location.

---

## Phase 2 - Triage (Clean Baseline)

Capture a snapshot of the machine's clean state **before** hardening, so any later change (yours or the red team's) can be diffed against a known-good reference.

```bash
bash ~/.rrintel/bin/triage-linux.sh
```

Review the output. Note the starting set of users with login shells, listening ports, running services, cron entries, and SUID binaries. This is your reference point for the rest of the round.

---

## Phase 3 - Harden

`harden-fedora.sh` applies 11 hardening sections plus SELinux configuration. **Always dry-run first** to review what will change before committing.

```bash
# Review what would change touches nothing
sudo bash ~/.rrintel/bin/harden-fedora.sh --dry-run

# Apply
sudo bash ~/.rrintel/bin/harden-fedora.sh

# Reload SSH to activate config changes
sudo systemctl reload sshd
```

### Useful overrides

The script is parameterized so policy can be tuned to the competition's rules without editing source:

| Option | Effect |
|---|---|
| `--dry-run` | Show what would change, touch nothing |
| `MIN_LEN=16` | Override minimum password length |
| `MAX_AGE=45` | Override `PASS_MAX_DAYS` |
| `LOCKOUT_N=3` | Override failed-attempt lockout threshold |
| `DO_SSHD=0` | Skip the SSH hardening section |
| `DO_SYSCTL=0` | Skip the sysctl section |

>  Read the [SSH cipher/MAC caveat](#ssh-ciphermac-caveat) **before** applying the cipher restriction can break an old scoring-engine SSH client, which directly costs points.

---

## Phase 4 - Watchdog

Start the continuous monitor in the background and leave it running for the full round.

```bash
nohup bash ~/.rrintel/bin/watchdog-linux.sh > /dev/null 2>&1 &
```

### Tunable variables

| Variable | Default | Effect |
|---|---|---|
| `INTERVAL` | `30` | Seconds between checks |
| `SUID_INTERVAL` | `10` | Run SUID scan every N cycles |
| `FAILTHRESH` | `10` | Failed-login count that triggers an alert |

The watchdog writes to a per-host log and pushes anything noteworthy to the shared `ALERTS.log`.

---

## Phase 5 - Monitor and Re-Triage

### Watch alerts live throughout the round

```bash
tail -f ~/.rrintel/ALERTS.log
```

### Re-triage after suspected red team activity

Diff the current state against the clean Phase 2 baseline to surface exactly what changed:

```bash
bash triage/triage-linux.sh --compare
```

New users, unexpected listeners, fresh cron entries, or new SUID binaries that weren't in the baseline are the signals to investigate and remediate.

---

## SSH Cipher/MAC Caveat

`harden-fedora.sh` restricts SSH ciphers, MACs, and key-exchange algorithms to modern values. If the scoring engine connects with an **older OpenSSH client**, the handshake can fail and `sshd` will drop the connection - you'll see it in the auth log, and the SSH check (if scored) will start failing.

**Quick fix** - remove the cipher restrictions without re-running the full hardening script:

```bash
sudo sed -i '/^Ciphers /d; /^MACs /d; /^KexAlgorithms /d' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh
```

`sshd -t` validates the config before reload so a syntax error can't take SSH down.

---

## Scoring-Safety Rules

Things that look like good hardening but cost points in a scored environment. **Do not do these:**

| Action | Why not |
|---|---|
| `PasswordAuthentication no` in sshd | Can lock out the scoring engine |
| Mass password reset | Breaks every credential-backed scored service at once |
| Enable firewall without knowing scored ports | Drops scored services = point loss |
| Disable services without confirming they're unscored | Direct point loss |
| VM rollback / revert | Competition conduct rules point deduction |
| Offensive scans against other teams | Immediate disqualification |
| Interfering with the scoring agent | Immediate disqualification |

---

## Alert and Log Locations

```
~/.rrintel/ALERTS.log                  - consolidated alerts
~/.rrintel/watchdog-linux-<host>.log   - full watchdog log
~/.rrintel/harden-fedora-<host>-<ts>.log - hardening run log
~/.rrintel/triage/<ts>/                - triage snapshots
```

---

## Quick Reference

```bash
# Bootstrap
sudo bash bootstrap/bootstrap-fedora.sh

# Triage (baseline, before hardening)
bash ~/.rrintel/bin/triage-linux.sh

# Harden (always dry-run first)
sudo bash ~/.rrintel/bin/harden-fedora.sh --dry-run
sudo bash ~/.rrintel/bin/harden-fedora.sh
sudo systemctl reload sshd

# Watchdog (background, full round)
nohup bash ~/.rrintel/bin/watchdog-linux.sh > /dev/null 2>&1 &

# Monitor
tail -f ~/.rrintel/ALERTS.log

# Re-triage after red team activity
bash triage/triage-linux.sh --compare

# Emergency: relax SSH ciphers if scoring engine can't connect
sudo sed -i '/^Ciphers /d; /^MACs /d; /^KexAlgorithms /d' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh
```