# Webbytics

**Self-hosted, cookie-free web analytics in a single PHP & SQLite file.**

**Live UI Preview:** [webzing.github.io/Webbytics](https://webzing.github.io/Webbytics/)

Webbytics is a lightweight, privacy-first alternative to Google Analytics. No Composer, no Node.js, no Docker, and no cookie banners required.

## Features

- **Single-File Architecture**: Tracking endpoint (`?t=1`), `< 1.5 KB` JS snippet (`?js=1`), 1×1 GIF pixel fallback (`?p=1`), SQLite auto-init, and dashboard UI all live in `webbytics.php`.
- **Cookie-Free Privacy**: Daily unique visitors are counted using a SHA-256 hash of `IP + User-Agent + Site ID + Daily Rotating Salt`. Expired salts are automatically purged.
- **SQLite WAL Mode**: Configured with `journal_mode = WAL` and `busy_timeout = 3000` for smooth concurrent writes.
- **Multi-Site Ready**: Track multiple domains or static apps from one dashboard using `data-site`.
- **SPA Support**: Automatically tracks `history.pushState` and `popstate` navigation.
- **Clean Data**: Strips ad tracking parameters (`utm_*`, `fbclid`, `gclid`), ignores common bots, and reads `CF-IPCountry` headers when behind Cloudflare.
- **Auto-Retention**: Raw hits older than 90 days are aggregated into `daily_summary` and pruned automatically—no cronjob needed.

## Requirements

- PHP **8.1+** with `pdo_sqlite` enabled (standard on almost all shared hosting and VPS setups).

## Quick Start

1. **Set your admin password** at the top of `webbytics.php`:
   ```bash
   php -r "echo password_hash('your-strong-password', PASSWORD_DEFAULT);"
   ```
   Replace `ADMIN_PASSWORD_HASH` in `webbytics.php` with the generated hash. (Default login password before changing is `webbytics`.)

2. **Upload `webbytics.php`** to your server (e.g., `https://stats.yourdomain.com/webbytics.php`).

3. **Add the tracking snippet** inside `<head>` on any website you want to track:
   ```html
   <script defer src="https://stats.yourdomain.com/webbytics.php?js=1" data-site="my-blog"></script>
   ```

## Updating

1. Download the new `webbytics.php` from the [latest release](https://github.com/webzing/Webbytics/releases/latest).
2. Copy your settings from the top of your old file into the new one, including `ADMIN_PASSWORD_HASH` and `DB_PATH`. If you never changed the default password, set your own hash now instead of copying the old one.
3. Replace the file on your server. Your data is in the separate SQLite file, so it isn't affected.

## Security Recommendation

By default, `DB_PATH` creates `webbytics_data.sqlite` in the same directory as `webbytics.php`. For production, point `DB_PATH` **outside your public web root**:

```php
const DB_PATH = __DIR__ . '/../data/webbytics.sqlite';
```

If you must keep it inside a web-accessible directory on Apache, add a `.htaccess` rule to block direct downloads:

```apache
<FilesMatch "\.(sqlite3?|db)(-wal|-shm|-journal)?$">
    Require all denied
</FilesMatch>
```

## License

Apache License 2.0 — Copyright 2026 Webzing
