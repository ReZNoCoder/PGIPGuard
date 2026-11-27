# PGIPGuard — v3.13.1

[راهنمای فارسی](README.fa.md) · [MIT license](LICENSE) · [Changelog (Persian)](CHANGELOG.fa.md)

PGIPGuard is a Telegram bot for PasarGuard administrators. It samples IPs reported by nodes, counts distinct IPs per user over a rolling window, and reports violations. It can optionally disable accounts after consecutive violations. Administrators can set per-user limits and exemptions.

## Install

Use a Linux server with `systemd`, `sudo`, Python 3.10 or newer, and access to Telegram and the panel. Online installation also requires `curl` and `tar`.

This command installs the latest published version:

```bash
installer="$(curl -fsSL https://raw.githubusercontent.com/ReZNoCoder/PGIPGuard/main/install.sh)" && [ -n "$installer" ] && sudo bash -c "$installer" -- install
```

If you already have the source, run `sudo bash install.sh` from its directory. Enter the `@BotFather` token and the administrator's numeric Telegram user ID when prompted. Separate multiple IDs with commas. The default install directory is `/root/pasarguard-ip-guard`; use `--dir` to change it.

## Connect the panel and run a scan

- Enable IP reporting on each Xray node. Set `statsUserOnline` to `true` under `policy.levels.0` in the existing Core configuration, then restart the Core. [PasarGuard Core documentation](https://docs.pasarguard.org/en/panel/core/)
- The PasarGuard admin account needs access to users and node statistics. On panels with role-based permissions, grant `users.read` and `nodes.stats`. Disabling or re-enabling users also requires `users.update`.
- In a private Telegram chat with the bot, send these commands separately from an authorized admin account. After `/setpanel`, send the HTTPS base URL, admin username, and password in one message. The bot verifies the login and stores the credentials in a restricted SQLite file.

```text
/start
/mode dry
/setpanel
/check
```

Verify the report against an online test account. Keep `dry` mode for reports only. Send `/mode live` after validation if you want the bot to disable accounts automatically.

## Usage and troubleshooting

Management buttons update the current message. Send a command such as `/setpanel` without arguments to open its input prompt, or send `/cancel` to leave it. The bot cleans up admin input after it successfully sends a response.

- `/status` shows the configuration and last scan, `/check` runs a scan, and `/help` opens the six-category settings guide.
- Manual scan results, operational errors, and important alerts stay in chat as separate messages without buttons. After upgrading, send `/start` to open the new dashboard.
- The defaults are two IPs and two consecutive violations. `/interval 60` sets both the scan interval and observation window to 60 seconds. Send `/window 120` afterwards if you want a different window.
- Use `/user USERNAME` to inspect one user's observations and `/resources` for process metrics. `/enable USERNAME` only re-enables accounts disabled by this bot.
- On the server, run `PGIPGuard` to open the service console. Options 2–4 start, stop, or restart the bot without a password for the configured Linux operator. To check why the bot isn't responding, run `sudo journalctl -u pasarguard-ip-guard -n 50 --no-pager`.

## Limitations

Only authorized admins receive diagnostic reports. Automatic scans suppress matching error notifications for an hour. Each failure is still recorded in the service log with its stack frames and safe diagnostic details.

One device can appear under several IPs when it changes networks. Connections that start and end between scans may be missed. Missing node data alone does not trigger a disable.

## Upgrade and development

Put the bot in `/mode dry`, run `PGIPGuard`, and choose **12) Update bot from GitHub (main)**. The menu checks for a newer version and asks for confirmation before upgrading. A non-root account needs `sudo` for this option.

Starting with v3.12.0, choose **13) Switch bot version (published tags)** to install an older or newer tagged version. The list marks the latest release and the installed version. Version switching keeps the management console and existing settings and data available.

If the menu has no update option, download and extract v3.9.0 or newer into a separate directory and run `sudo bash upgrade.sh /root/pasarguard-ip-guard` from there. Substitute your installation path as needed. The script tests the code and backs up managed files and the default data directory before copying files. Back up a custom database path separately. See the [upgrade guide (Persian)](UPGRADE.fa.md) for recovery details.

Install `requirements.txt` and run `python -m unittest discover -s tests -q` from the project root.
