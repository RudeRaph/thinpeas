# thinpeas.sh

A focused Linux privilege escalation enumeration script — a lightweight alternative to LinPEAS that skips the noise and only prints actionable findings, tagged by severity: `[HIT]` for likely wins, `[*]` for context, `[+]` for informational.

## What it checks

- Current user, groups, OS/kernel version
- Known kernel/sudo CVEs based on detected versions (PwnKit, DirtyPipe, Baron Samedit)
- Non-standard SUID binaries
- NOPASSWD sudo rules
- Root-owned writable files
- Writable systemd services
- World-writable directories
- Cron jobs (system-wide and per-user) and writable cron scripts
- Capabilities (`getcap`)
- Polkit/pkexec presence
- Writable Python import paths
- Interesting processes running as root
- Locally-listening network services
- Readable sensitive files (`/etc/shadow`, SSH keys, root's bash history)
- Config files containing hardcoded credentials
- MySQL/Samba credential exposure
- NFS exports with `no_root_squash`
- Docker/LXD group membership
- Writable `/etc/passwd` or `/etc/shadow`
- Installed tools useful for further exploitation

## Usage

```bash
chmod +x thinpeas.sh
./thinpeas.sh
```

No arguments needed — run it directly on the target. Review every `[HIT]` line first; those are the highest-value findings.

## Why not just use LinPEAS?

LinPEAS is comprehensive but verbose — thinpeas.sh trades completeness for speed and signal. It's meant for a fast first pass when you want to immediately see if there's a straightforward path to root before digging deeper.

## Requirements

Standard Linux userland tools only — `find`, `getcap`, `ss`, `ps`, `grep`, etc. Nothing to install.

## Notes

Built for use against HTB machines and authorized engagements. Provided as-is for educational purposes — always ensure you have explicit authorization before running enumeration tools against any system.
