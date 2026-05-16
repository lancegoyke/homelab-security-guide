# Home server security — a hardening checklist that survives contact with reality

A distilled, generalizable checklist for hardening a single-host Linux home server that exposes one or more web services to the internet. Generated from an audit of a real Ubuntu 24.04 home server in 2026; every item came from something that was actually broken, missed, or worth keeping.

Aimed at developers and curious sysadmins who already know Linux fundamentals but aren't full-time security engineers. It will not make you "secure" — there's no such thing — but it will close the most common failure modes and give you a vocabulary for thinking about the rest.

---

## How to read this document

Each section follows the same shape:

> **Principle.** One sentence.
> **Why it matters.** A short paragraph about the actual threat model.
> **How to apply.** Concrete steps or commands.
> **Common pitfalls.** The mistakes I made or saw in this audit.

You don't have to do everything at once. The order below is roughly priority-ordered for a typical home server: secrets first (because they're the most catastrophic loss), then network/auth (because they're the most common entry points), then drift detection (because what you fix today regresses tomorrow).

If you only do five things from this list:
1. Lock `.env` files at mode `0600`.
2. Put a reverse proxy in front of every web service and only expose ports 80/443 to the internet.
3. Use Tailscale (or similar mesh VPN) for admin panels — don't expose them publicly at all.
4. Install `fail2ban` (or CrowdSec) and `unattended-upgrades`.
5. Set up a nightly drift-check that emails you when configuration regresses.

---

## 1. Threat model first

> **Principle.** Decide what you're defending against before deciding what to harden.

> **Why it matters.** A home server is not a SaaS company. Most "best-practice" guides bake in assumptions that don't fit. You don't need a SOC-2 audit trail; you do need to think clearly about three threats:
> 1. **Opportunistic internet attackers** — bots scanning IP ranges for known CVEs, default creds, exposed admin panels. By volume, this is 99% of what you'll see.
> 2. **An attacker who lands one foothold** — say a compromised IoT device on your LAN, a malicious browser extension, or a phished credential. How much damage can they do once they're inside the perimeter?
> 3. **Loss of the box itself** — disk failure, theft, fire. Different mitigations (backups, encryption at rest).

> **How to apply.** Write one paragraph for each of those three threats and post it as a comment in your home server's documentation. Update it once a year. Most security decisions become obvious once you've named the threat.

> **Pitfalls.** Conflating "security" with "encryption." Most home server losses are not because someone broke crypto — they're because a forgotten admin panel had `admin/admin`, or a `.env` file was world-readable, or a friend's phone joined the wrong Wi-Fi.

---

## 2. Secrets and the `.env` problem

> **Principle.** Every file containing a credential should be mode `0600` (or `0400`) and owned by the runtime user — and you should *know* every place such a file exists.

> **Why it matters.** This is the single most common finding in home-server audits. Developers create `.env` files via `cp .env.example .env` and the default umask (0022) gives them mode `0644` — world-readable. Containers later mount these as bind volumes, so the secrets live both inside the container and on the host filesystem at world-readable perms. Anybody who gets a local shell — even a "nologin" Samba user with filesystem reach — can read your Stripe live secret keys.

> **How to apply.**
> - Audit: `find / -xdev -type f -name ".env*" -perm /044 2>/dev/null` (lists every `.env` file readable by `other`).
> - Lock down: `chmod 0600 /path/to/.env` for each.
> - Make the parent directory `0700`: `chmod 0700 /home/<user>` if the runtime user owns the env files.
> - Track every location. In one audit I found three copies of "the same" `.env`: the deploy-time template, the bind-mounted runtime copy on a separate volume, and historical `.env.backup.<timestamp>` files from manual edits. All needed the same treatment.
> - In your application repo's `settings.py` / config loader: never have a fallback to a hard-coded default for security-sensitive values. `os.environ["DJANGO_SECRET_KEY"]` is correct; `os.environ.get("DJANGO_SECRET_KEY", "fallback-string")` is not — that fallback ends up in your repo history forever and is forgeable by anyone who reads it.
> - After tightening perms on any file that was previously world-readable, **rotate the secrets inside it**. You don't know whether they leaked.

> **Pitfalls.**
> - Deploy scripts that re-create `.env` files with default umask. Solution: in the deploy script, `umask 077` *before* writing the file, or `chmod 0600` *after*.
> - Backups copying world-readable files to a less-protected destination (an S3 bucket with permissive ACLs, an rsync target). Encrypt backups at rest.
> - Git-credentials stored in `~/.git-credentials` mode `0600` — fine — but inside a backup tarball where perms aren't preserved. Same story for `~/.aws/credentials`.
> - Secrets in process memory leaking via `/proc/<pid>/environ`. Default Linux perms protect this, but if you run any service that exposes `/proc` to less-trusted callers, audit.

---

## 3. Network exposure and the principle of least binding

> **Principle.** A service that doesn't need to listen on `0.0.0.0` should not listen on `0.0.0.0`.

> **Why it matters.** Every port bound on `0.0.0.0` is reachable from every network the host is connected to: LAN, Tailnet, Docker bridges, physical NICs you forgot about. Most internal services (databases, message brokers, admin panels) only need to be reachable from one place — usually localhost or a specific bridge network. Binding to `0.0.0.0` because "it's easier" turns a single-network exposure problem into a multi-network one.

> **How to apply.**
> - Inventory: `ss -tlnp 2>&1 | awk '/0\.0\.0\.0:/ {print $4}'`. Every line is a port reachable from anywhere on the host.
> - For each, ask: who actually needs to connect to this? If the answer is "the same host" or "containers on the same Docker network," it should bind to `127.0.0.1` or a private bridge IP.
> - In `docker-compose.yml`, write `ports: ["127.0.0.1:8086:8086"]` not `ports: ["8086:8086"]`. The former binds only on loopback; the latter exposes to the LAN.
> - For services managed by systemd, look for `bind to` / `listen on` / `address` directives in their config and pin them.
> - For services that genuinely need broader reach (Plex, an MQTT broker for IoT sensors), bind them to a specific network interface — not `0.0.0.0` — using directives like `interfaces = lo enp0s1` (Samba) or compose syntax `ports: ["192.168.0.103:1883:1883"]`.

> **Pitfalls.**
> - **Docker bypasses the host firewall.** `docker run -p 8086:8086` inserts iptables ACCEPT rules in a chain that runs *before* UFW's rules. UFW says "deny 8086," Docker says "accept 8086 for this container," Docker wins. This is by Docker's design. Fixes: bind container ports to `127.0.0.1:` in compose, OR install [`ufw-docker`](https://github.com/chaifeng/ufw-docker) which bridges UFW into Docker's chains.
> - Services with config that defaults to `0.0.0.0` and is "commented out" in the file: the comment isn't doing anything; the default still applies. Always set the value explicitly.
> - Bind addresses change between IPv4 and IPv6 silently. `[::]:8086` means "all IPv6 interfaces" — equivalent to `0.0.0.0:8086` for v4.

---

## 4. Reverse proxy in front of every web service

> **Principle.** The internet should reach exactly one process on your server — the reverse proxy — which terminates TLS and forwards to your apps over localhost.

> **Why it matters.** Without a reverse proxy:
> - Every app re-implements TLS (or worse, doesn't).
> - Every app needs to handle Let's Encrypt cert renewal.
> - You can only expose one app per port: 443 → Nextcloud, but where does the second service go?
> - You can't centrally rate-limit, log, or block.

> With a reverse proxy (Nginx Proxy Manager, Caddy, Traefik, or vanilla Nginx):
> - Only the proxy talks to the internet.
> - The proxy gets the cert, terminates TLS, forwards plain HTTP to `127.0.0.1:<app-port>`.
> - You can host N apps behind N hostnames on the same IP.
> - Logs, WAF rules, rate limits live in one place.

> **How to apply.**
> - Pick a proxy. For self-hosters: Caddy if you want zero-config TLS, Nginx Proxy Manager if you want a UI, Traefik if you do Docker-heavy setups. Vanilla Nginx if you like writing configs.
> - Bind the proxy to `0.0.0.0:80` and `0.0.0.0:443` (those are the only ports your router should forward).
> - Bind every backend service to `127.0.0.1:<port>` (or a private Docker network reachable by the proxy).
> - Add HSTS (`Strict-Transport-Security` header), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin` in the proxy's response headers — or set them at the app level. The proxy is the right place to add them globally.
> - Force-redirect HTTP → HTTPS at the proxy.
> - In each backend app, trust `X-Forwarded-Proto: https` so it knows the user came in over TLS even though the proxy hits it via plain HTTP. For Django: `SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")`.

> **Pitfalls.**
> - **Origin IP exposure.** If a hostname points directly at your IP (`example.com A 203.0.113.10`), an attacker who finds it can hit your reverse proxy with any `Host:` header for any other hostname you serve and bypass per-host protections that live higher up (Cloudflare WAF, Cloudflare Access). If you front *some* hostnames with Cloudflare but leave others direct-DNS, the direct-DNS hostnames expose the origin IP for *all* of them. Either: front everything through Cloudflare, OR restrict your origin to Cloudflare's IP ranges in your host firewall, OR use Cloudflare Authenticated Origin Pulls (mTLS).
> - **Forgetting to set `SECURE_PROXY_SSL_HEADER` in the app** — the app thinks the user is on HTTP because the proxy strips TLS before forwarding. Result: session cookies sent without `Secure` flag, no HSTS issued, mixed-content warnings.
> - **TLS termination at proxy + plain HTTP to backend.** This is fine if both are on the same host (the plain hop is over loopback). It is NOT fine if the backend is on a different host on the same LAN — a compromised LAN device can sniff or MITM. Tunnel via SSH, Tailscale, or use mTLS between proxy and backend.

---

## 5. Make admin panels private with a mesh VPN

> **Principle.** If a panel grants admin power (reverse proxy admin, container manager, monitoring dashboard, IoT broker), it should be reachable only from devices you've personally enrolled into a mesh VPN — never from the public internet, and ideally not from your LAN either.

> **Why it matters.** Most home-server compromises start with a poorly authenticated admin panel: Portainer with a default password, a Pi-hole admin reachable from any LAN device, a Grafana with `admin/admin`. The mistake isn't always "the password is weak" — it's "the panel is reachable in the first place." If only your devices can connect, a weak password is a recoverable mistake. If anyone on your LAN can connect, a weak password is game over.

> **How to apply.**
> - Install Tailscale on the server and on every device you want to use to administer it. Other options: WireGuard, Twingate, Cloudflare Tunnel with Access, Pomerium.
> - For each admin panel, decide its policy:
>   - **Tailnet-only** (recommended for most): bind the listener to the Tailscale interface address, OR firewall-deny non-Tailnet traffic on that port.
>   - **Tailnet + LAN** (compromise): allow LAN subnets too, deny everything else. Slightly less strict but keeps your existing bookmarks working.
>   - **Behind Cloudflare Access**: useful if you want to admin from a friend's machine without installing Tailscale; uses SSO + device posture.
> - Use a firewall (UFW, nftables) to enforce. Specifically: a `DENY` rule for the admin port, and `ALLOW` rules for `lo` and the Tailscale interface that come *before* the deny in rule order (or use stateful "from" matchers).
> - Validate by trying to reach the panel from a non-enrolled device (your phone on cellular, an incognito laptop session) — should be `Connection refused` or timeout.

> **Pitfalls.**
> - **Rule order.** Firewalls are usually first-match-wins. If a legacy `ALLOW 81` rule comes before your new `DENY 81`, the DENY is shadow-blocked. Always check with `ufw status numbered` or `iptables -L INPUT -n --line-numbers`.
> - **Tailscale's own bypass.** Tailscale installs an iptables chain (`ts-input`) that runs before UFW. Traffic via `tailscale0` is ACCEPTed before UFW gets a chance to evaluate. This is usually what you want, but if you're trying to debug "why does my DENY rule not block this Tailscale request?" — that's why.
> - **Forgetting that LAN-IP from a Tailscale-enrolled device is still LAN traffic.** Your laptop on the same LAN as the server reaches `192.168.0.50:81` via the LAN, not via Tailscale, even though Tailscale is running. The hostname-based access (`http://flexion:81` with MagicDNS, or via the Tailnet IP `100.x.x.x:81`) does go through Tailscale.

---

## 6. SSH posture

> **Principle.** Key-based auth only, root login explicitly disabled, sensible timeouts, no agent forwarding, every authorized key audited.

> **Why it matters.** SSH is your last line of defense — if it fails, an attacker has shell access and game-over is one `sudo -l` away. SSH is also the most-attacked service on the public internet; default-config sshd on port 22 sees hundreds of brute-force attempts per minute on a public IP.

> **How to apply.**
> - **Key-only auth.** In `/etc/ssh/sshd_config`: `PasswordAuthentication no`, `PubkeyAuthentication yes`, `ChallengeResponseAuthentication no`, `UsePAM yes`.
> - **Explicit root denial.** `PermitRootLogin no`. The default is `prohibit-password` which is fine if root has no keys, but explicit is better than implicit.
> - **Rate-limit auth attempts.** `MaxAuthTries 3`, `LoginGraceTime 30`.
> - **Idle session cleanup.** `ClientAliveInterval 300`, `ClientAliveCountMax 2`.
> - **Disable agent forwarding** unless you actively use it. `AllowAgentForwarding no`. (If an attacker compromises the server while you're connected with agent forwarding, they can hijack your agent and reach every other system you SSH to.)
> - **Disable X11 forwarding** on a server. `X11Forwarding no`.
> - Use the **drop-in directory** pattern: don't edit `/etc/ssh/sshd_config` directly. Add a file like `/etc/ssh/sshd_config.d/00-hardening.conf` with your overrides. Lower numbers win because sshd uses first-match-wins. Make sure `sshd_config` has `Include /etc/ssh/sshd_config.d/*.conf` at the top — modern Ubuntu/Debian do; older installs may not.
> - **Validate before reloading.** `sudo sshd -t && sudo systemctl reload ssh`. Reload (not restart) preserves your existing session if something is wrong with the new config.
> - **Audit `~/.ssh/authorized_keys` quarterly.** Every line should be identifiable to a specific device. The trailing comment after the key is conventionally the device name — `ssh-ed25519 AAAA... <user>@<device>`. Anything you can't identify, delete.
> - Consider moving sshd to a non-standard port — `Port 22022` for instance. Doesn't add real security (port scanners find it), but reduces brute-force noise volume by 99%.

> **Pitfalls.**
> - `authorized_keys` mode `0644` is accepted by sshd but lets any local user read the file and see what other devices can log in as you — useful recon for an attacker. Make it `0600`.
> - Stale `authorized_keys-2020-06-18.backup` files. sshd only reads `authorized_keys` (no `.backup`, no `.old`), so they don't enable login — but they're inventory of what *used to* be authorized, useful to an attacker. Delete or move them out of the user's `.ssh/` directory.
> - `~/.ssh/known_hosts` accumulates entries for every host you've ever connected to. If your private key is compromised, this is the attacker's roadmap to your other infrastructure. Periodically prune.
> - Many users keep multiple private keys lying around (`id_rsa`, `id_rsa_old`, `id_rsa_company`, …). If you don't use it, delete it. Each key is a credential.

---

## 7. Default-deny firewall + brute-force defense

> **Principle.** The kernel firewall should default-deny on the INPUT chain, with explicit ALLOWs for what you actually expose. A separate process should ban IPs that fail auth repeatedly.

> **Why it matters.** Even if every service is configured perfectly, you still want belt-and-braces protection against new exposures (someone runs `docker run -p 8086:8086` for testing and forgets), and you want attackers ban-listed after they've tried a few thousand passwords.

> **How to apply.**
> - **UFW** is the easiest abstraction over iptables/nftables on Ubuntu/Debian:
>   ```
>   sudo ufw default deny incoming
>   sudo ufw default allow outgoing
>   sudo ufw allow 80,443/tcp           # web
>   sudo ufw allow 22/tcp               # ssh (or whatever port you put it on)
>   sudo ufw allow in on tailscale0     # mesh VPN
>   sudo ufw enable
>   ```
> - **fail2ban** parses logs and inserts temporary bans:
>   ```
>   sudo apt install fail2ban
>   # /etc/fail2ban/jail.local
>   [DEFAULT]
>   bantime = 1h
>   findtime = 10m
>   maxretry = 5
>   backend = systemd
>   [sshd]
>   enabled = true
>   port = 22
>   ```
> - **CrowdSec** is the modern alternative — community-fed threat intelligence, pre-emptively bans known bad IPs:
>   ```
>   curl -s https://install.crowdsec.net | sudo sh
>   sudo cscli collections install crowdsecurity/sshd crowdsecurity/nginx
>   sudo apt install crowdsec-firewall-bouncer-iptables
>   ```
> - Apply login rate-limits at your reverse proxy too — Nginx `limit_req_zone`, Caddy `rate_limit`, etc.

> **Pitfalls.**
> - The Docker-vs-UFW issue described earlier. Even with UFW configured perfectly, Docker's published ports may be open.
> - fail2ban's defaults assume rsyslog-style log files. On systemd-journal-only systems set `backend = systemd` or it sees nothing.
> - Banning yourself. Add your home IP (or Tailnet range) to fail2ban's `ignoreip`. Same for your CrowdSec whitelist.

---

## 8. Update hygiene

> **Principle.** Security patches must install themselves, and the system must restart into them when reboots are needed.

> **Why it matters.** The two most common ways home servers get compromised in 2026 are (1) an unpatched application CVE and (2) an unpatched OS CVE. Both are solvable with automation; neither happens by accident.

> **How to apply.**
> - **`unattended-upgrades`** on Debian/Ubuntu installs security updates daily, automatically. It's installed by default on Ubuntu but you should verify it's enabled and configured to pull from the security pocket:
>   ```
>   sudo dpkg-reconfigure -plow unattended-upgrades
>   # /etc/apt/apt.conf.d/50unattended-upgrades — verify these origins are uncommented:
>   #   "${distro_id}:${distro_codename}-security";
>   #   "${distro_id}ESM:${distro_codename}-infra-security";   # if you have Ubuntu Pro/ESM
>   ```
> - **Enable auto-reboot** for kernel/libc updates that require it:
>   ```
>   # /etc/apt/apt.conf.d/50unattended-upgrades — add:
>   Unattended-Upgrade::Automatic-Reboot "true";
>   Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
>   Unattended-Upgrade::Automatic-Reboot-Time "04:00";
>   ```
> - **Canonical Livepatch** (Ubuntu Pro) keeps the running kernel patched without a reboot; useful between scheduled reboots.
> - **Pin Docker images to digests, not `:latest`.** `image: nextcloud/all-in-one@sha256:abc...`. Use Renovate, Watchtower-with-monitor-only, or Dependabot to bump these via PR — human-in-the-loop review.
> - **Major-version software** — like Nextcloud Server, Postgres, etc. — usually does NOT auto-upgrade. Schedule a quarterly "what's behind upstream" check. In one audit I found a Nextcloud server running version 24 (EOL ~2023) inside a container that pulled `:latest` of a *wrapper* — the wrapper was current, but the wrapped Nextcloud needed manual click-through to step from 24 → 25 → … → current. Three years of unpatched advisories.
> - Track reboot debt: `test -f /var/run/reboot-required && cat /var/run/reboot-required.pkgs`. Display this in your shell prompt or login banner if you like noisy reminders.

> **Pitfalls.**
> - Running `apt list --upgradable` and saying "I'll get to it later." You won't. Automate.
> - `unattended-upgrades` is installed but its `Allowed-Origins` doesn't include the security pocket. Silent failure: it installs nothing.
> - Floating Docker tags (`:latest`, `:stable`, `:2`) auto-pulling a new image at next `compose up`. The new image might break compatibility or introduce vulnerabilities. Pin to digests for stability.
> - Apps with their own upgrade flow (Nextcloud, Mastodon, GitLab CE) need their own watchdog — apt won't touch them.

---

## 9. The "what doesn't auto-fix" set: drift detection

> **Principle.** Every fix you apply manually will eventually be undone — by a deploy, an apt upgrade, a configuration restore, or your future self. Detect regression automatically and notify yourself.

> **Why it matters.** The half-life of a manual fix on a busy server is measured in months. A nightly drift-check is the difference between "I'm secure now" and "I'm secure today and I'll find out within 24 hours if I'm not."

> **How to apply.** Write a single shell script with one function per check, called by a systemd timer, output piped to email or a webhook. Keep it dumb: detect, don't auto-fix. The cost of a false positive (an email) is much lower than the cost of an autonomous remediator fighting your intentional change.
>
> Suggested checks for a typical home server:
> - Files matching `.env*` under known paths with mode broader than `0600`.
> - New TCP listeners on `0.0.0.0` compared to a known baseline.
> - `systemctl is-active` for fail2ban / ufw / auditd / your reverse proxy.
> - `/var/run/reboot-required` present.
> - TLS cert expiry within 14 days for each hostname you serve (check from outside via `openssl s_client` or read the proxy's cert DB).
> - Major version of long-lived software (Nextcloud, Postgres, etc.) compared to upstream.
> - HTTP response headers — for each public hostname, check that HSTS, X-Frame-Options, etc. are still being sent. Catches the "deploy reset my settings.py" regression.
> - Disk usage on each volume — alert above 90%.
> - Unauthorized SSH key additions: hash `~/.ssh/authorized_keys`, diff to yesterday's hash.

> **Pitfalls.**
> - Writing a check that takes 5+ seconds without timeout. One slow check delays everything else. Use `timeout 10` or its equivalent.
> - Setting the email destination to a local-only mailbox and never reading it. Use Gmail SMTP relay, Pushover, ntfy, or a Slack webhook — something that actually reaches your phone.
> - Auto-remediation that fights intentional changes. Your weekly cleanup intentionally chmods something to `0644` for a test, and at 02:00 your "drift fix" reverts it. Detection-only is safer.
> - No baseline. The "new ports on `0.0.0.0`" check needs a captured baseline from when you set up the check. Bake snapshotting into the script.

---

## 10. Backup strategy: 3-2-1 with encryption

> **Principle.** Three copies of any data you'd cry to lose, on two different media, with one copy offsite. All copies encrypted at rest, with the key stored separately from the data.

> **Why it matters.** A RAID array is not a backup. Snapshots on the same disk are not backups. `rsync` to a USB drive sitting on the server is not a backup. Backups protect against accidental deletion, ransomware, and disk failure all at once — and only if they live somewhere that the primary system can't reach to overwrite them.

> **How to apply.**
> - **Primary backup tool:** [restic](https://restic.net) (deduplicating, encrypted, supports many backends), [borg](https://www.borgbackup.org) (same), or [Kopia](https://kopia.io). Avoid raw `rsync` for incremental retention.
> - **Backends:** Backblaze B2 (cheap), Wasabi (cheap, no egress fees), S3 (flexible), Hetzner Storage Box (Europe-friendly). Encryption is client-side via restic/borg/kopia — the cloud provider never sees plaintext.
> - **What to back up:**
>   - Application databases (`pg_dumpall` before file backup so you get a consistent snapshot).
>   - Application persistent data directories.
>   - `/etc` for system config.
>   - User home directories — but consider excluding `~/.cache`, `~/node_modules`, etc.
> - **Restic example:**
>   ```bash
>   export RESTIC_REPOSITORY=b2:mybucket:/flexion
>   export RESTIC_PASSWORD=<store in your password manager>
>   restic backup /etc /home/lance /mnt/persistent
>   restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 12 --prune
>   restic check    # weekly: verify backup integrity
>   ```
> - **Restore drill** — quarterly, restore to a sandbox VM and verify it boots. Untested backups are wishes.

> **Pitfalls.**
> - **Write-credentials on the source machine can also delete cloud-side backups.** Use B2/S3 *application keys* with `s3:DeleteObject` denied, or use restic's `--read-data` only on a separate verifier machine. Append-only mode means ransomware on the server can't destroy your backups.
> - **Backup encryption keys stored next to the data they protect.** If the key lives at `/root/.restic-pass` on the server, an attacker who roots the server can decrypt your backups. Store the key in a password manager that doesn't sync to the server.
> - **Forgetting that `/home/lance/.env.prod` is in your backup.** After tightening file perms on the live system, the backup still has the world-readable copy from the prior snapshot. Re-snapshot, prune the old ones, or rotate the secrets to invalidate the leaked copies.

---

## 11. Logging that survives a compromise

> **Principle.** If a file lives only on the compromised host, an attacker can delete it. Ship copies somewhere else.

> **Why it matters.** Logs are how you reconstruct what happened. A motivated attacker's first move after gaining root is to clean `/var/log` — your last 30 days of evidence, gone. Even if you don't intend to prosecute or formally investigate, knowing what was accessed, when, and from where is the difference between "rebuild from a backup" and "rebuild from a backup older than the compromise."

> **How to apply.**
> - Use systemd's journal with persistent storage: `sudo mkdir -p /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal && sudo systemctl restart systemd-journald`.
> - For sensitive operations, install `auditd` and add rules for files that should rarely change:
>   ```
>   # /etc/audit/rules.d/<server>.rules
>   -w /etc/shadow -p wa -k id_creds
>   -w /etc/sudoers -p wa -k sudoers
>   -w /etc/sudoers.d -p wa -k sudoers
>   -w /etc/ssh/sshd_config -p wa -k sshd
>   -w /root/.ssh/authorized_keys -p wa -k ssh_keys
>   -w /<user>/.ssh/authorized_keys -p wa -k ssh_keys
>   -w /var/run/docker.sock -p rwa -k docker_socket
>   ```
> - Ship logs off-host. Cheapest: a `cron` that nightly tars `/var/log/auth.log` + `/var/log/audit/` and uploads to your backup. Better: rsyslog to a separate host or a cloud log service (Papertrail, Loggly, BetterStack).
> - Bump retention. Ubuntu defaults `/etc/logrotate.d/rsyslog` to 4 weeks — too short. Bump `rotate 4` to `rotate 52` for auth.log if you have space.

> **Pitfalls.**
> - Audit logs growing unbounded. Set a max size in `/etc/audit/auditd.conf` (`max_log_file = 100` MB, `num_logs = 12`).
> - Audit rules with paths that move on package upgrades. Use the canonical path, not a symlink target.

---

## 12. Container runtime: the one privilege escalation everyone misses

> **Principle.** A container with `/var/run/docker.sock` mounted is root on the host.

> **Why it matters.** Docker authentication is by socket access, not by socket permissions. Mounting the socket as `:ro` does not prevent issuing API calls — only the daemon's authorization stops them, and Docker by default has no authorization layer. Any process inside a container with the socket mounted can:
> 1. Issue `POST /containers/create` with `Binds: ["/:/host:rw"]` and `Privileged: true`.
> 2. Start the new container.
> 3. Now they have a privileged container with the host's root filesystem mounted writable.

> Common offenders: Portainer, Watchtower, Nextcloud AIO, Traefik (sometimes), most "auto-update my containers" tools.

> **How to apply.**
> - **Audit:** `docker ps -q | xargs -I {} docker inspect {} --format '{{.Name}} mounts:{{range .Mounts}} {{.Source}}->{{.Destination}}({{.Mode}}){{end}}' | grep docker.sock`.
> - **For each finding:** decide if the container *really* needs the full Docker API, or just a subset. Almost always it needs less than it asks for.
> - **Use a socket proxy:** [Tecnativa/docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy) exposes only the specific API endpoints a tool needs. Portainer needs `CONTAINERS`, `IMAGES`, `NETWORKS` — but not `EXEC`, `POST_CONTAINERS_CREATE`, etc. depending on your use case.
> - **For tools that genuinely need full socket access** (Nextcloud AIO master, by design): treat them as a part of the trusted compute base. Their admin credentials are root-equivalent. Use a strong unique password, MFA where the tool supports it, and bind their UI to localhost or a Tailnet interface — never publicly.

> **Pitfalls.**
> - `:ro` on the bind mount is a lie. Test it: `docker exec <container> docker ps` will succeed even with `:ro`.
> - Other capabilities to watch for: `--privileged`, `--cap-add SYS_ADMIN`, `--pid host`, `--network host`. Each has its specific risk; in general, default-deny and add only what's needed.

---

## 13. Specific anti-patterns to fix when you find them

A grab-bag of "if you see this on your server, fix it" items, distilled from the audit:

- **Samba `[storage]` with `guest ok = Yes` and `force user = <admin>`.** Anonymous LAN read-write as your admin user. Almost certainly not what you want.
- **NFS daemons running with empty `/etc/exports`.** rpcbind, mountd, statd all listening, no actual shares served. Mask the services: `sudo systemctl mask nfs-server rpcbind nfs-mountd`.
- **Mosquitto MQTT broker with no `password_file` set.** Default `eclipse-mosquitto:2` allows anonymous. Add auth, or bind to localhost.
- **InfluxDB / Grafana / Prometheus on `0.0.0.0`.** Bind to localhost; put behind your reverse proxy if remote access is needed.
- **`iperf3.service` enabled and running.** Most home servers don't need a long-running bandwidth test target. Disable.
- **CUPS / cups-browsed running.** Print server has had a string of recent CVEs (Sept 2024 RCE chain). If you don't print from the server, disable both services.
- **`samba-ad-dc.service` enabled but `server role = standalone`.** Leftover from an experiment. Disable.
- **Old `core` dumps and backup zips in user home directories.** Credential treasure if disk is ever imaged. Periodically purge or move to encrypted backup.
- **Multiple Docker images on `:latest`.** Each is a supply-chain risk. Pin to digests.

---

## 14. Make it easy to share

> **Principle.** A good security posture for one home server is mostly a good security posture for every home server. Generalize and document so others don't have to repeat your discoveries.

If you're keeping notes for yourself, also keep them in a form you can hand to a friend running a similar setup. Each item should be expressible as:

- **Symptom you might observe** (e.g., "world-readable `.env` files in your repo deploys")
- **Why it's a problem** (concrete threat model)
- **How to detect it** (one-liner shell command)
- **How to fix it** (specific config or commands)
- **How to keep it fixed** (drift check, deploy-time guard, or upstream fix)

This document is structured that way. If you adapt it for your environment, keep the structure — it makes the difference between a curiosity and a tool.

---

## Appendix: shell one-liners for a quick health check

```bash
# Listening sockets bound publicly
ss -tlnp 2>/dev/null | awk '/0\.0\.0\.0:/ {print $4}' | sort -u

# World-readable secret-shaped files
find / -xdev -type f -name ".env*" -perm /044 2>/dev/null

# Local users with login shells
getent passwd | awk -F: '$7 ~ /\/(bash|zsh|sh|fish)$/ && $3 >= 1000 {print $1, $7}'

# Sudoers
sudo -l -U <username>

# Recent failed SSH attempts
sudo journalctl -u sshd --since "24 hours ago" | grep -iE "fail|invalid" | wc -l

# Containers with docker.sock mounted
docker ps -q | xargs -I {} docker inspect {} --format '{{.Name}} {{range .Mounts}}{{.Source}} {{end}}' | grep docker.sock

# Reboot debt
test -f /var/run/reboot-required && cat /var/run/reboot-required.pkgs

# Open ports as seen from outside (run from a non-LAN host)
nmap -Pn -p 22,80,443,3389,5900 your.public.ip

# UFW rule list with shadow detection
sudo ufw status numbered
```

---

## License

This document is intended for sharing. Use it, adapt it, fork it. No attribution required, but feedback / PR-style improvements welcome.
