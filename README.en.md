# PasarGuard IP Guard — v3.5.4

[راهنمای فارسی](README.fa.md) · [MIT License](LICENSE)

## What the bot does

PGIPGuard is a Telegram bot for PasarGuard panel administrators. It scans the IP addresses reported by the panel's nodes and counts how many distinct IPs it observed for each user within a configurable time window. An IP reported by several nodes counts once.

You can set a global limit, override it for individual users, or exempt users from monitoring. In `dry` mode the bot reports violations. In `live` mode it disables the user's account in the panel after the configured number of consecutive violations and notifies the admins. One device may appear under several IPs when it changes networks, and short connections between scans may go undetected.

## Install on the server

1. Use an Ubuntu or Debian server with `systemd` and `sudo` access. Installation from GitHub requires `curl` and `tar`.
2. Get a Telegram bot token from `@BotFather` and have the admin's numeric Telegram user ID ready. Separate multiple admin IDs with commas.
3. Run this command on the server. The installer downloads the `v3.5.4` release from GitHub.

   ```bash
   installer="$(curl -fsSL https://raw.githubusercontent.com/ReZNoCoder/PGIPGuard/v3.5.4/install.sh)" && [ -n "$installer" ] && sudo bash -c "$installer" -- install
   ```

   If you already downloaded the project files, run `sudo bash install.sh` from the project directory.

4. Enter the bot token and admin IDs when prompted. The installer sets up the dependencies, the `pasarguard-ip-guard` service, and the `PGIPGuard` management console. Run `PGIPGuard` on the server to check the service status. The Linux account configured at install time can use menu options 2, 3, and 4 to start, stop, or restart the bot without a password.

## Set up the bot in Telegram after installation

1. Create a PasarGuard API key with `users.read` and `nodes.stats` access. Account disabling and re-enabling also require `users.update`. Enable user IP reporting on the Xray nodes by setting `statsUserOnline` to `true` under `policy.levels.0` in the existing Core configuration, then apply the configuration and restart the Core.
2. Open a private chat with the bot using a Telegram account whose numeric ID you entered during installation. Send these commands separately, using your actual HTTPS panel URL and API key in `/setpanel`. The bot stores the panel configuration in SQLite and applies it immediately.

   ```text
   /start
   /mode dry
   /setpanel https://panel.example.com pg_key_xxx
   ```

3. Send the following commands in order, one per message. This example sets a two-IP limit, scans every 60 seconds, looks back 120 seconds, and requires a violation in two consecutive scans. Send `/window` after `/interval` because `/interval` also resets the window.

   ```text
   /limit 2
   /interval 60
   /window 120
   /consecutive 2
   /check
   /status
   ```

4. Check the report with an online test account. Use `/user TEST_USER` to see the IPs observed for that account. If `/status` shows that scheduled scans are paused, send `/resume`.
5. Keep `dry` mode for reporting only. If you want the bot to disable accounts automatically, send `/mode live` after verifying the test reports.
