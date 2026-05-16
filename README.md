# Homelab Security Guide

A distilled checklist for hardening a single-host Linux home server that exposes services to the internet. Written for developers and curious sysadmins who already know Linux fundamentals but aren't full-time security engineers.

**[Read the guide →](GUIDE.md)**

Generated from an audit of a real Ubuntu 24.04 home server in 2026; every item came from something that was actually broken, missed, or worth keeping.

## What's in scope

- Threat modeling for a home server (vs. enterprise)
- Secret management — `.env` files, permissions, rotation
- Network exposure, reverse proxies, mesh VPNs for admin panels
- SSH hardening, brute-force defense, firewall posture
- Update hygiene, drift detection
- Docker runtime security (the `docker.sock` escalation everyone misses)
- Backup strategy and logging that survives compromise
- A grab-bag of common anti-patterns

The guide is structured so each item is testable. Every section gives you a one-line shell command to detect the issue, the specific fix, and how to keep it fixed (drift check, deploy-time guard, or upstream fix).

## Who this is for

- People running self-hosted services (Nextcloud, Jellyfin, Plex, Home Assistant, Vaultwarden, etc.)
- Developers with a personal Django/Rails/Node app on a VPS
- Anyone whose threat model is "opportunistic bots + a friend's compromised laptop on my Wi-Fi"

Not for: production SaaS at scale, regulated industries, threat models involving nation-state actors. There are better resources for those.

## How to use it

Skim the table of contents in [GUIDE.md](GUIDE.md). The order is roughly priority-ordered for a typical home server. If you only do five things, the introduction tells you which five.

Each section follows the same shape:

- **Principle.** One sentence.
- **Why it matters.** Concrete threat model, not abstract security theater.
- **How to apply.** Specific commands you can paste.
- **Common pitfalls.** What I (or someone in the audit it came from) actually got wrong.

## Contributing

PRs welcome. If you find something inaccurate, missing, or out of date, open an issue or a PR. The guide is intentionally opinionated — if you disagree with a recommendation, the right move is usually a PR adding nuance, not silently divergent advice. But add nuance anyway; security guides that pretend everything is unambiguous don't survive contact with real systems.

Conventions:

- Keep the "Principle / Why / How / Pitfalls" structure when adding sections.
- Prefer one concrete example over an exhaustive list.
- Cite specific advisories or CVEs only when the recommendation hinges on them — most advice should stand on first principles, not on "this CVE happened once."
- Tested commands beat untested ones. If you can't test, say so.

## License

[CC BY-SA 4.0](LICENSE) — share and adapt with attribution and share-alike.
