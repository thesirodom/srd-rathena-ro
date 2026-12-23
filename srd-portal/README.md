# srd-portal

Small web page for the HomeRO server: server monitor, create a game account, change its password,
and (GM only) edit EXP/drop rates and per-player autoloot. It writes straight to rAthena's `login`
table, its own `srd_autoloot` table and `conf/import/battle_conf.txt`, and is meant for the home LAN only.

- URL: `https://ragnarok.toughferret.com` (Cloudflare DNS `A` record to `192.168.47.131`, DNS only, so it works on the home LAN only)
- Stack: Flask + PyMySQL, served by waitress on `127.0.0.1:8080`, behind nginx on port 443, run by systemd (`srd-portal.service`).
- Port 80 on the Pi belongs to other sites; this portal uses 443 only.
- New accounts get `group_id 0` (normal player). Server accounts (id below 2000000 or sex `S`) cannot be changed here.
- Passwords are stored as plain text, the same as rAthena with `use_MD5_passwords: no`.

## HTTPS certificate (one time)

Let's Encrypt via DNS-01 with a Cloudflare token (Zone DNS Edit, `toughferret.com` only) kept in
`~/.secrets/cloudflare.ini` (mode 600, line `dns_cloudflare_api_token=...`):

```bash
sudo apt install certbot python3-certbot-dns-cloudflare
sudo certbot certonly --dns-cloudflare --dns-cloudflare-credentials ~/.secrets/cloudflare.ini -d ragnarok.toughferret.com
```

`certbot.timer` renews it; `deploy.sh` installs a hook that reloads nginx after each renewal.

## Deploy on the Pi

```bash
cd ~/rathena && git pull
~/rathena/srd-portal/deploy.sh
```

`deploy.sh` creates the virtualenv, writes `~/.srd-portal.env` (`DB_PASS` copied from `~/.rathena-secrets`,
and a generated `SECRET_KEY` for signing the login cookie),
installs the systemd unit and the nginx site, and opens port 443 in ufw for `192.168.47.0/24`.

## Settings (environment)

| Variable | Default |
| --- | --- |
| `DB_PASS` | required |
| `SECRET_KEY` | required (signs the session cookie; changing it logs everyone out) |
| `COOKIE_SECURE` | `1` (set `0` only for local testing over plain http) |
| `DB_HOST` / `DB_PORT` | `127.0.0.1` / `3306` |
| `DB_USER` / `DB_NAME` | `ragnarok` / `ragnarok` |
| `SERVER_NAME` | `HomeRO` |

## GM login and rate editor

- `/login`: sign in with a game account in group 99 (Admin). The session lasts 8 hours and is checked
  against the `login` table on every request, so a password change, ban or loss of GM ends it.
- Every POST form carries a per-session CSRF token.
- `/admin/rates`: EXP rates, drop rates (normal / boss / MVP) and drop-chance caps. Values are percent
  integers (100 = x1); an empty field removes the override. Saving rewrites only those keys in
  `conf/import/battle_conf.txt`, keeps every other line, writes atomically and keeps the last 20 copies
  in `conf/import/battle_conf.backup/`.
- New rates apply after `@reloadbattleconf` in game, or the page's *Restart map-server* button
  (`sudo -n systemctl restart rathena-map`, disconnects everyone online).

## Per-player autoloot

- `/admin/autoloot` (GM only): for each account, a maximum drop rate, item types and up to 10 item IDs.
  An item is picked up if it matches any of the three. All empty = off.
- Settings are stored in `srd_autoloot` and apply to every character of the account.
  `npc/custom/srd_autoloot.txt` applies them on login, and within 10 seconds for players already online.
- First install: the map-server must load that script, either by a restart or, without
  disconnecting anyone, `@loadnpc npc/custom/srd_autoloot.txt` in game.
- Players do not need permission for `@autoloot`. If someone who has it (such as a GM) changes it in
  game, that lasts until their next login or the next save here.

## Logs

```bash
journalctl -u srd-portal -f
```
