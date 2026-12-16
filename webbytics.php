<?php
/**
 * Webbytics — Self-Hosted Minimalist Analytics
 * Single-file, cookie-free, privacy-first web analytics in PHP 8.1+ & SQLite.
 *
 * @license Apache-2.0
 * @version 1.0.1
 */

declare(strict_types=1);

// ============================================================================
// CONFIGURATION — Edit these values before uploading to your server
// ============================================================================

// 1. Admin password hash. Default password is "webbytics".
//    Generate your own in terminal: php -r "echo password_hash('your-strong-password', PASSWORD_DEFAULT);"
const ADMIN_PASSWORD_HASH = '$2y$10$7F/VfTHHmrfnO9biJQiwx.o4UWlvjBAJlzepboFfHpz5aRhB7JOf.'; // Default: "webbytics"

function is_default_password(): bool {
    return password_verify('webbytics', ADMIN_PASSWORD_HASH);
}

// 2. SQLite database path.
//    SECURITY TIP: For maximum security, point this OUTSIDE your public web root,
//    e.g. __DIR__ . '/../data/webbytics.sqlite'
const DB_PATH = __DIR__ . '/webbytics_data.sqlite';

// 3. Timezone for daily bucketing and salt rotation (e.g. 'UTC', 'Asia/Kuala_Lumpur')
const TIMEZONE = 'UTC';

// 4. Allowed site IDs (e.g. ['myblog', 'myapp.com']). Leave empty [] to accept any data-site.
const ALLOWED_SITES = [];

// 5. Raw hit retention in days. Older raw hits are aggregated into daily_summary & pruned.
const RETENTION_DAYS = 90;

// 6. Respect browser Do-Not-Track (DNT) header
const RESPECT_DNT = true;

// ============================================================================
// BOOTSTRAP & DATABASE
// ============================================================================

date_default_timezone_set(TIMEZONE);

function get_db(): PDO {
    static $pdo = null;
    if ($pdo !== null) {
        return $pdo;
    }

    $dir = dirname(DB_PATH);
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }

    $pdo = new PDO('sqlite:' . DB_PATH, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);

    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA busy_timeout = 3000;');
    $pdo->exec('PRAGMA synchronous = NORMAL;');

    $pdo->exec('
        CREATE TABLE IF NOT EXISTS daily_salts (
            day TEXT PRIMARY KEY,
            salt TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            day TEXT NOT NULL,
            site TEXT NOT NULL,
            visitor_hash TEXT NOT NULL,
            path TEXT NOT NULL,
            referrer TEXT,
            device TEXT NOT NULL,
            browser TEXT NOT NULL,
            os TEXT NOT NULL,
            country TEXT
        );

        CREATE TABLE IF NOT EXISTS daily_summary (
            day TEXT NOT NULL,
            site TEXT NOT NULL,
            pageviews INTEGER NOT NULL DEFAULT 0,
            visitors INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (day, site)
        );

        CREATE INDEX IF NOT EXISTS idx_hits_site_ts ON hits(site, ts);
        CREATE INDEX IF NOT EXISTS idx_hits_site_day_visitor ON hits(site, day, visitor_hash);
    ');

    return $pdo;
}

// ============================================================================
// HELPERS
// ============================================================================

function get_client_ip(): string {
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $key) {
        if (!empty($_SERVER[$key])) {
            $ip = trim(explode(',', $_SERVER[$key])[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                return $ip;
            }
        }
    }
    return '0.0.0.0';
}

function is_https(): bool {
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        return true;
    }
    // Behind a TLS-terminating proxy (Cloudflare, nginx, ...) PHP itself only sees HTTP
    $proto = explode(',', $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')[0];
    return strtolower(trim($proto)) === 'https';
}

function is_bot(string $ua): bool {
    if ($ua === '' || strlen($ua) < 10) {
        return true;
    }
    return (bool) preg_match(
        '/bot|crawl|spider|slurp|mediapartners|facebookexternalhit|bingpreview|curl|wget|python|go-http-client|headless|lighthouse|pingdom|uptime|statuscake|ahrefs|semrush|mj12bot|bytespider|petalbot|gptbot|claudebot/i',
        $ua
    );
}

function parse_ua(string $ua): array {
    // Device
    $device = 'Desktop';
    if (preg_match('/ipad|tablet|playbook|silk|(android(?!.*mobile))/i', $ua)) {
        $device = 'Tablet';
    } elseif (preg_match('/mobile|iphone|ipod|android|blackberry|opera mini|iemobile/i', $ua)) {
        $device = 'Mobile';
    }

    // OS
    $os = 'Other';
    if (preg_match('/iphone|ipad|ipod/i', $ua)) {
        $os = 'iOS';
    } elseif (preg_match('/android/i', $ua)) {
        $os = 'Android';
    } elseif (preg_match('/windows/i', $ua)) {
        $os = 'Windows';
    } elseif (preg_match('/macintosh|mac os x/i', $ua)) {
        $os = 'macOS';
    } elseif (preg_match('/linux/i', $ua)) {
        $os = 'Linux';
    }

    // Browser
    $browser = 'Other';
    if (preg_match('/edg\//i', $ua)) {
        $browser = 'Edge';
    } elseif (preg_match('/opr\/|opera/i', $ua)) {
        $browser = 'Opera';
    } elseif (preg_match('/firefox|fxios/i', $ua)) {
        $browser = 'Firefox';
    } elseif (preg_match('/chrome|crios/i', $ua)) {
        $browser = 'Chrome';
    } elseif (preg_match('/safari/i', $ua)) {
        $browser = 'Safari';
    }

    return [$device, $browser, $os];
}

function clean_path(string $rawPath): string {
    $parts = parse_url($rawPath);
    $path  = $parts['path'] ?? '/';
    if ($path === '') {
        $path = '/';
    }

    if (!empty($parts['query'])) {
        $strip = ['fbclid', 'gclid', 'mc_cid', 'mc_eid', 'ref'];
        // Filter the raw pairs: parse_str() would rename keys such as "a.b" to "a_b"
        $query = array_filter(explode('&', $parts['query']), function (string $pair) use ($strip): bool {
            $key = strtolower(urldecode(explode('=', $pair, 2)[0]));
            return $key !== '' && !str_starts_with($key, 'utm_') && !in_array($key, $strip, true);
        });
        if (!empty($query)) {
            $path .= '?' . implode('&', $query);
        }
    }

    return substr($path, 0, 500);
}

function clean_referrer(string $rawRef, string $site): ?string {
    if ($rawRef === '') {
        return null;
    }
    $host = parse_url($rawRef, PHP_URL_HOST);
    if (!$host) {
        return null;
    }
    $host = preg_replace('/^www\./i', '', strtolower($host));
    $cleanSite = preg_replace('/^www\./i', '', strtolower($site));
    if ($host === $cleanSite || $host === '') {
        return null;
    }
    return substr($host, 0, 200);
}

function get_daily_salt(PDO $db, string $day): string {
    $stmt = $db->prepare('SELECT salt FROM daily_salts WHERE day = ?');
    $stmt->execute([$day]);
    $row = $stmt->fetch();
    if ($row) {
        return $row['salt'];
    }

    $salt = bin2hex(random_bytes(16));
    $ins  = $db->prepare('INSERT OR IGNORE INTO daily_salts (day, salt) VALUES (?, ?)');
    $ins->execute([$day, $salt]);

    // First hit of a new day: older salts are no longer needed, so drop them right away
    $db->prepare('DELETE FROM daily_salts WHERE day < ?')->execute([$day]);

    $stmt->execute([$day]);
    return (string) ($stmt->fetch()['salt'] ?? $salt);
}

function run_retention_cleanup(PDO $db): void {
    $today  = date('Y-m-d');
    $cutoff = time() - (RETENTION_DAYS * 86400);
    $cutDay = date('Y-m-d', $cutoff);

    $db->beginTransaction();
    try {
        // Purge expired salts
        $stmt = $db->prepare('DELETE FROM daily_salts WHERE day < ?');
        $stmt->execute([$today]);

        // Aggregate hits older than retention window into daily_summary
        $agg = $db->prepare('
            INSERT OR REPLACE INTO daily_summary (day, site, pageviews, visitors)
            SELECT day, site, COUNT(*), COUNT(DISTINCT visitor_hash)
            FROM hits
            WHERE day < ?
            GROUP BY day, site
        ');
        $agg->execute([$cutDay]);

        // Delete pruned raw hits
        $del = $db->prepare('DELETE FROM hits WHERE day < ?');
        $del->execute([$cutDay]);

        $db->commit();
    } catch (Throwable $e) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
    }
}

function record_hit(string $site, string $path, string $referrer): void {
    if (RESPECT_DNT && ($_SERVER['HTTP_DNT'] ?? '') === '1') {
        return;
    }

    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    if (is_bot($ua)) {
        return;
    }

    $site = substr(preg_replace('/[^a-zA-Z0-9._-]/', '', $site), 0, 100);
    if ($site === '') {
        return;
    }
    if (!empty(ALLOWED_SITES) && !in_array($site, ALLOWED_SITES, true)) {
        return;
    }

    $db   = get_db();
    $now  = time();
    $day  = date('Y-m-d', $now);
    $salt = get_daily_salt($db, $day);
    $ip   = get_client_ip();

    $visitorHash = substr(hash('sha256', $ip . '|' . $ua . '|' . $site . '|' . $salt), 0, 32);
    [$device, $browser, $os] = parse_ua($ua);

    $country = null;
    if (!empty($_SERVER['HTTP_CF_IPCOUNTRY']) && preg_match('/^[A-Z]{2}$/', $_SERVER['HTTP_CF_IPCOUNTRY'])) {
        $cc = $_SERVER['HTTP_CF_IPCOUNTRY'];
        if ($cc !== 'XX' && $cc !== 'T1') {
            $country = $cc;
        }
    }

    $stmt = $db->prepare('
        INSERT INTO hits (ts, day, site, visitor_hash, path, referrer, device, browser, os, country)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ');
    $stmt->execute([
        $now,
        $day,
        $site,
        $visitorHash,
        clean_path($path),
        clean_referrer($referrer, $site),
        $device,
        $browser,
        $os,
        $country,
    ]);

    // Probabilistic cleanup (1% chance per hit, no cronjob needed)
    if (random_int(1, 100) === 1) {
        run_retention_cleanup($db);
    }
}

// ============================================================================
// ROUTE 1: TRACKER JAVASCRIPT (?js=1) — Under 1.5KB
// ============================================================================

if (isset($_GET['js'])) {
    header('Content-Type: application/javascript; charset=utf-8');
    header('Cache-Control: public, max-age=86400');
    header('Access-Control-Allow-Origin: *');

    // The endpoint comes from the script's own URL, so it always matches how the page loaded it
    echo <<<'JS'
!function(){var d=document,w=window,l=w.location,s=d.currentScript;if(!s)return;var e=s.src.split("?")[0]+"?t=1",site=s.getAttribute("data-site")||l.hostname,loc=s.getAttribute("data-local");if(!loc&&/^(localhost|127\.0\.0\.1)$/.test(l.hostname))return;var last="",ref=d.referrer||"";try{if(new URL(ref).hostname===l.hostname)ref=""}catch(x){}function send(){var p=l.pathname+l.search;if(p===last)return;last=p;var payload=JSON.stringify({s:site,p:p,r:ref});ref="";if(navigator.sendBeacon){navigator.sendBeacon(e,payload)}else{fetch(e,{method:"POST",body:payload,keepalive:!0}).catch(function(){})}}if(w.history&&history.pushState){var push=history.pushState;history.pushState=function(){push.apply(this,arguments);send()};w.addEventListener("popstate",send)}send()}();
JS;
    exit;
}

// ============================================================================
// ROUTE 2: TRACKING ENDPOINT (?t=1) & PIXEL FALLBACK (?p=1)
// ============================================================================

if (isset($_GET['t'])) {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type');

    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
        http_response_code(204);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $raw  = file_get_contents('php://input');
        $data = json_decode((string) $raw, true);
        if (is_array($data) && !empty($data['s'])) {
            record_hit(
                (string) $data['s'],
                (string) ($data['p'] ?? '/'),
                (string) ($data['r'] ?? '')
            );
        }
    }

    http_response_code(204);
    exit;
}

if (isset($_GET['p'])) {
    $site = (string) ($_GET['s'] ?? '');
    $path = (string) ($_GET['u'] ?? '/');
    if ($site !== '') {
        // The Referer header here is the page embedding the pixel, not where the visitor came from
        record_hit($site, $path, '');
    }
    header('Content-Type: image/gif');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    // 1x1 transparent GIF
    echo base64_decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7');
    exit;
}

// ============================================================================
// SESSION & AUTHENTICATION FOR DASHBOARD
// ============================================================================

session_set_cookie_params([
    'lifetime' => 86400 * 7,
    'path'     => '/',
    'secure'   => is_https(),
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

if (isset($_GET['logout'])) {
    $_SESSION = [];
    session_destroy();
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
    exit;
}

$loginError = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['password'])) {
    $token = (string) ($_POST['csrf'] ?? '');
    if (hash_equals($_SESSION['csrf'], $token)) {
        $pw = (string) $_POST['password'];
        if (password_verify($pw, ADMIN_PASSWORD_HASH)) {
            session_regenerate_id(true);
            $_SESSION['webbytics_auth'] = true;
            header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
            exit;
        }
    }
    usleep(300000); // 300ms brute-force delay
    $loginError = 'Invalid password.';
}

$isAuthed = !empty($_SESSION['webbytics_auth']);

// ============================================================================
// LOGIN VIEW
// ============================================================================

if (!$isAuthed):
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Webbytics — Sign In</title>
<style>
  :root { --bg: #F6F5F0; --card: #FFFFFF; --ink: #111111; --muted: #666560; --line: #DFDDD6; --accent: #E1251B; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; background: var(--bg); color: var(--ink); min-height: 100vh; display: grid; place-items: center; padding: 24px; }
  .box { width: 100%; max-width: 380px; background: var(--card); border: 1px solid var(--ink); padding: 32px; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; letter-spacing: -0.02em; margin-bottom: 24px; }
  .dot { width: 10px; height: 10px; background: var(--accent); display: inline-block; }
  label { display: block; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 8px; font-weight: 600; }
  input[type="password"] { width: 100%; padding: 11px 12px; border: 1px solid var(--line); font-size: 15px; background: #FFF; color: var(--ink); outline: none; margin-bottom: 16px; }
  input[type="password"]:focus { border-color: var(--ink); }
  button { width: 100%; padding: 12px; background: var(--ink); color: #FFF; border: none; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; cursor: pointer; }
  button:hover { background: var(--accent); }
  .err { color: var(--accent); font-size: 13px; margin-bottom: 14px; font-weight: 500; }
  .meta { margin-top: 18px; font-size: 12px; color: var(--muted); border-top: 1px solid var(--line); padding-top: 14px; }
</style>
</head>
<body>
  <form class="box" method="post">
    <div class="brand"><span class="dot"></span> WEBBYTICS</div>
    <?php if ($loginError): ?><div class="err"><?= htmlspecialchars($loginError) ?></div><?php endif; ?>
    <label for="pw">Admin Password</label>
    <input id="pw" type="password" name="password" autofocus required placeholder="Enter password">
    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
    <button type="submit">Access Dashboard</button>
    <div class="meta">Cookie-free · Single-file PHP &amp; SQLite</div>
  </form>
</body>
</html>
<?php
exit;
endif;

// ============================================================================
// AUTHENTICATED ACTIONS: CLEANUP & CSV EXPORT
// ============================================================================

$db = get_db();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'cleanup') {
    if (hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? ''))) {
        run_retention_cleanup($db);
        $db->exec('PRAGMA optimize;');
    }
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?') . '?cleaned=1');
    exit;
}

$range = (string) ($_GET['range'] ?? '7d');
$daysMap = ['today' => 1, '7d' => 7, '30d' => 30, '90d' => 90];
$days = $daysMap[$range] ?? 7;

$siteFilter = (string) ($_GET['site'] ?? '');

$startDay = ($days === 1) ? date('Y-m-d') : date('Y-m-d', strtotime('-' . ($days - 1) . ' days'));
$endDay   = date('Y-m-d');

$prevEndDay   = date('Y-m-d', strtotime($startDay . ' -1 day'));
$prevStartDay = date('Y-m-d', strtotime($prevEndDay . ' -' . ($days - 1) . ' days'));

if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="webbytics-' . $range . '-' . date('Ymd') . '.csv"');
    $out = fopen('php://output', 'w');
    fputcsv($out, ['Timestamp', 'Day', 'Site', 'Path', 'Referrer', 'Device', 'Browser', 'OS', 'Country']);

    $sql = 'SELECT datetime(ts, "unixepoch") as dt, day, site, path, referrer, device, browser, os, country FROM hits WHERE day >= ?';
    $params = [$startDay];
    if ($siteFilter !== '') {
        $sql .= ' AND site = ?';
        $params[] = $siteFilter;
    }
    $sql .= ' ORDER BY ts DESC LIMIT 50000';
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    while ($row = $stmt->fetch(PDO::FETCH_NUM)) {
        foreach ($row as &$cell) {
            if (is_string($cell) && isset($cell[0]) && in_array($cell[0], ['=', '+', '-', '@'], true)) {
                $cell = "'" . $cell;
            }
        }
        fputcsv($out, $row);
    }
    fclose($out);
    exit;
}

// ============================================================================
// DASHBOARD QUERIES
// ============================================================================

$sites = $db->query('
    SELECT DISTINCT site FROM (
        SELECT site FROM hits
        UNION
        SELECT site FROM daily_summary
    ) ORDER BY site ASC
')->fetchAll(PDO::FETCH_COLUMN);

function query_kpis(PDO $db, string $fromDay, string $toDay, string $site): array {
    $where = 'day >= ? AND day <= ?';
    $params = [$fromDay, $toDay];
    if ($site !== '') {
        $where .= ' AND site = ?';
        $params[] = $site;
    }
    $stmt = $db->prepare("SELECT COUNT(*) as pv, COUNT(DISTINCT visitor_hash) as uv FROM hits WHERE $where");
    $stmt->execute($params);
    $raw = $stmt->fetch() ?: ['pv' => 0, 'uv' => 0];

    $stmtSum = $db->prepare("SELECT COALESCE(SUM(pageviews),0) as pv, COALESCE(SUM(visitors),0) as uv FROM daily_summary WHERE $where");
    $stmtSum->execute($params);
    $sum = $stmtSum->fetch() ?: ['pv' => 0, 'uv' => 0];

    return [
        'pv' => (int) $raw['pv'] + (int) $sum['pv'],
        'uv' => (int) $raw['uv'] + (int) $sum['uv'],
    ];
}

$currKpi = query_kpis($db, $startDay, $endDay, $siteFilter);
$prevKpi = query_kpis($db, $prevStartDay, $prevEndDay, $siteFilter);

function calc_delta(int $curr, int $prev): ?float {
    if ($prev === 0) {
        return $curr > 0 ? 100.0 : null;
    }
    return round((($curr - $prev) / $prev) * 100, 1);
}

$pvDelta = calc_delta($currKpi['pv'], $prevKpi['pv']);
$uvDelta = calc_delta($currKpi['uv'], $prevKpi['uv']);
$avgViews = $currKpi['uv'] > 0 ? round($currKpi['pv'] / $currKpi['uv'], 2) : 0;

// Daily series for chart
$series = [];
for ($i = $days - 1; $i >= 0; $i--) {
    $d = date('Y-m-d', strtotime("-$i days"));
    $series[$d] = ['day' => $d, 'pv' => 0, 'uv' => 0];
}

$where = 'day >= ? AND day <= ?';
$params = [$startDay, $endDay];
if ($siteFilter !== '') {
    $where .= ' AND site = ?';
    $params[] = $siteFilter;
}

$stmtSeries = $db->prepare("SELECT day, COUNT(*) as pv, COUNT(DISTINCT visitor_hash) as uv FROM hits WHERE $where GROUP BY day");
$stmtSeries->execute($params);
foreach ($stmtSeries->fetchAll() as $r) {
    if (isset($series[$r['day']])) {
        $series[$r['day']]['pv'] += (int) $r['pv'];
        $series[$r['day']]['uv'] += (int) $r['uv'];
    }
}

$stmtSumSeries = $db->prepare("SELECT day, SUM(pageviews) as pv, SUM(visitors) as uv FROM daily_summary WHERE $where GROUP BY day");
$stmtSumSeries->execute($params);
foreach ($stmtSumSeries->fetchAll() as $r) {
    if (isset($series[$r['day']])) {
        $series[$r['day']]['pv'] += (int) $r['pv'];
        $series[$r['day']]['uv'] += (int) $r['uv'];
    }
}
$seriesList = array_values($series);

function top_dimension(PDO $db, string $col, string $where, array $params, int $limit = 10, bool $excludeNull = false): array {
    $extra = $excludeNull ? " AND $col IS NOT NULL AND $col != ''" : '';
    $stmt = $db->prepare("
        SELECT COALESCE($col, 'Direct') as label, COUNT(*) as pv, COUNT(DISTINCT visitor_hash) as uv
        FROM hits
        WHERE $where $extra
        GROUP BY label
        ORDER BY pv DESC
        LIMIT $limit
    ");
    $stmt->execute($params);
    return $stmt->fetchAll();
}

$topPages     = top_dimension($db, 'path', $where, $params, 12);
$topReferrers = top_dimension($db, 'referrer', $where, $params, 10);
$topDevices   = top_dimension($db, 'device', $where, $params, 5);
$topBrowsers  = top_dimension($db, 'browser', $where, $params, 6);
$topCountries = top_dimension($db, 'country', $where, $params, 8, true);

// Current script URL for snippet generator
$scheme   = is_https() ? 'https' : 'http';
$host     = $_SERVER['HTTP_HOST'] ?? 'yourdomain.com';
$selfPath = strtok($_SERVER['REQUEST_URI'] ?? '/webbytics.php', '?');
$jsUrl    = $scheme . '://' . $host . $selfPath . '?js=1';
$dbSizeKb = file_exists(DB_PATH) ? round(filesize(DB_PATH) / 1024, 1) : 0;

function h(string $str): string {
    return htmlspecialchars($str, ENT_QUOTES, 'UTF-8');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Webbytics — Minimalist Analytics</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;700&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #F6F5F0;
    --surface: #FFFFFF;
    --ink: #111111;
    --muted: #666560;
    --line: #DFDDD6;
    --accent: #E1251B;
    --green: #15803D;
    --mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, monospace;
    --sans: "DM Sans", -apple-system, BlinkMacSystemFont, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: var(--sans); background: var(--bg); color: var(--ink); line-height: 1.45; -webkit-font-smoothing: antialiased; }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 24px 20px 60px; }

  /* Header */
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 2px solid var(--ink); padding-bottom: 16px; margin-bottom: 24px; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 20px; letter-spacing: -0.03em; }
  .dot { width: 11px; height: 11px; background: var(--accent); display: inline-block; }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

  select, .btn { font-family: var(--sans); font-size: 13px; font-weight: 500; padding: 7px 12px; border: 1px solid var(--ink); background: var(--surface); color: var(--ink); cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; gap: 6px; }
  .btn:hover { background: var(--ink); color: #FFF; }
  .btn-ghost { border-color: var(--line); color: var(--muted); }
  .btn-ghost:hover { border-color: var(--ink); background: transparent; color: var(--ink); }
  .range-group { display: inline-flex; border: 1px solid var(--ink); background: var(--surface); }
  .range-group a { font-size: 12px; font-weight: 600; padding: 7px 11px; text-decoration: none; color: var(--ink); border-right: 1px solid var(--line); }
  .range-group a:last-child { border-right: none; }
  .range-group a.active { background: var(--ink); color: #FFF; }

  /* Alert banner */
  .banner { background: #FFF8E6; border: 1px solid #D97706; padding: 10px 14px; font-size: 13px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; gap: 12px; }
  .banner code { font-family: var(--mono); font-size: 12px; background: rgba(0,0,0,0.06); padding: 2px 5px; }

  /* KPI Grid */
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); border: 1px solid var(--ink); background: var(--surface); margin-bottom: 24px; }
  .kpi { padding: 20px; border-right: 1px solid var(--line); }
  .kpi:last-child { border-right: none; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 700; margin-bottom: 8px; }
  .kpi-val { font-family: var(--mono); font-size: 32px; font-weight: 500; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; }
  .kpi-delta { font-family: var(--mono); font-size: 12px; margin-top: 6px; color: var(--muted); }
  .delta-up { color: var(--green); }
  .delta-down { color: var(--accent); }

  /* Chart Box */
  .panel { background: var(--surface); border: 1px solid var(--ink); margin-bottom: 24px; }
  .panel-head { display: flex; justify-content: space-between; align-items: center; padding: 14px 20px; border-bottom: 1px solid var(--line); }
  .panel-title { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; font-weight: 700; }
  .legend { display: flex; gap: 16px; font-size: 12px; color: var(--muted); }
  .legend span { display: inline-flex; align-items: center; gap: 6px; }
  .swatch-pv { width: 10px; height: 2px; background: var(--ink); }
  .swatch-uv { width: 10px; height: 2px; background: var(--accent); }
  .chart-wrap { padding: 20px; position: relative; }
  svg.chart { width: 100%; height: 230px; display: block; overflow: visible; }
  .tooltip { position: absolute; pointer-events: none; background: var(--ink); color: #FFF; font-family: var(--mono); font-size: 11px; padding: 6px 10px; display: none; white-space: nowrap; z-index: 10; }

  /* Tables Grid */
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 24px; }
  .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; margin-bottom: 24px; }
  .table-list { width: 100%; border-collapse: collapse; font-size: 13px; }
  .table-list th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 10px 20px; border-bottom: 1px solid var(--line); font-weight: 600; }
  .table-list th.num, .table-list td.num { text-align: right; font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .table-list td { padding: 10px 20px; border-bottom: 1px solid var(--line); position: relative; }
  .table-list tr:last-child td { border-bottom: none; }
  .bar-bg { position: absolute; left: 0; top: 0; bottom: 0; background: rgba(225, 37, 27, 0.07); pointer-events: none; }
  .cell-label { position: relative; z-index: 1; word-break: break-all; }
  .empty { padding: 28px 20px; text-align: center; color: var(--muted); font-size: 13px; }

  /* Snippet & Footer */
  .snippet-box { background: var(--surface); border: 1px solid var(--ink); padding: 18px 20px; margin-bottom: 24px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
  .snippet-code { font-family: var(--mono); font-size: 12px; background: var(--bg); padding: 10px 12px; border: 1px solid var(--line); flex: 1; min-width: 260px; overflow-x: auto; white-space: nowrap; }
  footer { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; font-size: 12px; color: var(--muted); border-top: 1px solid var(--line); padding-top: 16px; }

  @media (max-width: 900px) {
    .kpi-grid { grid-template-columns: 1fr 1fr; }
    .kpi:nth-child(2) { border-right: none; }
    .kpi:nth-child(1), .kpi:nth-child(2) { border-bottom: 1px solid var(--line); }
    .grid-2, .grid-3 { grid-template-columns: 1fr; }
  }
  @media (max-width: 520px) {
    .kpi-grid { grid-template-columns: 1fr; }
    .kpi { border-right: none; border-bottom: 1px solid var(--line); }
    .kpi:last-child { border-bottom: none; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand"><span class="dot"></span> WEBBYTICS</div>
    <div class="controls">
      <form method="get" style="display:inline">
        <input type="hidden" name="range" value="<?= h($range) ?>">
        <select name="site" onchange="this.form.submit()" aria-label="Filter by site">
          <option value="">All Sites (<?= count($sites) ?>)</option>
          <?php foreach ($sites as $s): ?>
            <option value="<?= h($s) ?>" <?= $siteFilter === $s ? 'selected' : '' ?>><?= h($s) ?></option>
          <?php endforeach; ?>
        </select>
      </form>

      <div class="range-group">
        <?php foreach (['today' => 'Today', '7d' => '7D', '30d' => '30D', '90d' => '90D'] as $k => $lbl): ?>
          <a href="?range=<?= $k ?>&site=<?= urlencode($siteFilter) ?>" class="<?= $range === $k ? 'active' : '' ?>"><?= $lbl ?></a>
        <?php endforeach; ?>
      </div>

      <a class="btn" href="?export=csv&range=<?= h($range) ?>&site=<?= urlencode($siteFilter) ?>">Export CSV</a>
      <a class="btn btn-ghost" href="?logout=1">Sign Out</a>
    </div>
  </header>

  <?php if (is_default_password()): ?>
  <div class="banner">
    <span><strong>Security Notice:</strong> You are using the default password (<code>webbytics</code>). Update <code>ADMIN_PASSWORD_HASH</code> at the top of this PHP file before deploying publicly.</span>
  </div>
  <?php endif; ?>

  <?php if (isset($_GET['cleaned'])): ?>
  <div class="banner" style="background:#ECFDF5;border-color:#15803D;">
    <span>Retention cleanup &amp; SQLite optimization completed.</span>
  </div>
  <?php endif; ?>

  <!-- KPI ROW -->
  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Pageviews</div>
      <div class="kpi-val"><?= number_format($currKpi['pv']) ?></div>
      <div class="kpi-delta">
        <?php if ($pvDelta !== null): ?>
          <span class="<?= $pvDelta >= 0 ? 'delta-up' : 'delta-down' ?>"><?= ($pvDelta >= 0 ? '+' : '') . $pvDelta ?>%</span> vs prev period
        <?php else: ?>
          No prior baseline
        <?php endif; ?>
      </div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Unique Visitors</div>
      <div class="kpi-val"><?= number_format($currKpi['uv']) ?></div>
      <div class="kpi-delta">
        <?php if ($uvDelta !== null): ?>
          <span class="<?= $uvDelta >= 0 ? 'delta-up' : 'delta-down' ?>"><?= ($uvDelta >= 0 ? '+' : '') . $uvDelta ?>%</span> vs prev period
        <?php else: ?>
          No prior baseline
        <?php endif; ?>
      </div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Views / Visitor</div>
      <div class="kpi-val"><?= number_format($avgViews, 2) ?></div>
      <div class="kpi-delta">Cookie-free daily hash</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Top Device</div>
      <div class="kpi-val" style="font-size:24px;padding-top:6px;"><?= !empty($topDevices) ? h($topDevices[0]['label']) : '—' ?></div>
      <div class="kpi-delta"><?= !empty($topDevices) ? number_format((int)$topDevices[0]['pv']) . ' views' : 'Awaiting traffic' ?></div>
    </div>
  </section>

  <!-- TIME SERIES SVG CHART -->
  <section class="panel">
    <div class="panel-head">
      <span class="panel-title">Traffic Overview (<?= h($startDay) ?> to <?= h($endDay) ?>)</span>
      <div class="legend">
        <span><i class="swatch-pv"></i> Pageviews</span>
        <span><i class="swatch-uv"></i> Unique Visitors</span>
      </div>
    </div>
    <div class="chart-wrap">
      <div id="tooltip" class="tooltip"></div>
      <svg id="chart" class="chart" viewBox="0 0 1000 220" preserveAspectRatio="none"></svg>
    </div>
  </section>

  <!-- PAGES & REFERRERS -->
  <section class="grid-2">
    <div class="panel" style="margin-bottom:0">
      <div class="panel-head"><span class="panel-title">Top Pages</span></div>
      <?php if (empty($topPages)): ?>
        <div class="empty">No pageviews recorded in this range yet.</div>
      <?php else: $maxPv = max(1, (int) $topPages[0]['pv']); ?>
      <table class="table-list">
        <thead><tr><th>Path</th><th class="num">Views</th><th class="num">Visitors</th></tr></thead>
        <tbody>
        <?php foreach ($topPages as $row): $pct = round(($row['pv'] / $maxPv) * 100, 1); ?>
          <tr>
            <td><div class="bar-bg" style="width:<?= $pct ?>%"></div><span class="cell-label"><?= h($row['label']) ?></span></td>
            <td class="num"><?= number_format((int) $row['pv']) ?></td>
            <td class="num"><?= number_format((int) $row['uv']) ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>

    <div class="panel" style="margin-bottom:0">
      <div class="panel-head"><span class="panel-title">Top Referrers</span></div>
      <?php if (empty($topReferrers)): ?>
        <div class="empty">No referrer data recorded yet.</div>
      <?php else: $maxPv = max(1, (int) $topReferrers[0]['pv']); ?>
      <table class="table-list">
        <thead><tr><th>Source</th><th class="num">Views</th><th class="num">Visitors</th></tr></thead>
        <tbody>
        <?php foreach ($topReferrers as $row): $pct = round(($row['pv'] / $maxPv) * 100, 1); ?>
          <tr>
            <td><div class="bar-bg" style="width:<?= $pct ?>%"></div><span class="cell-label"><?= h($row['label']) ?></span></td>
            <td class="num"><?= number_format((int) $row['pv']) ?></td>
            <td class="num"><?= number_format((int) $row['uv']) ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>
  </section>

  <!-- DEVICES, BROWSERS, COUNTRIES -->
  <section class="grid-3">
    <div class="panel" style="margin-bottom:0">
      <div class="panel-head"><span class="panel-title">Devices</span></div>
      <?php if (empty($topDevices)): ?><div class="empty">No data</div><?php else: ?>
      <table class="table-list">
        <tbody>
        <?php foreach ($topDevices as $row): ?>
          <tr><td><?= h($row['label']) ?></td><td class="num"><?= number_format((int) $row['pv']) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>

    <div class="panel" style="margin-bottom:0">
      <div class="panel-head"><span class="panel-title">Browsers</span></div>
      <?php if (empty($topBrowsers)): ?><div class="empty">No data</div><?php else: ?>
      <table class="table-list">
        <tbody>
        <?php foreach ($topBrowsers as $row): ?>
          <tr><td><?= h($row['label']) ?></td><td class="num"><?= number_format((int) $row['pv']) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>

    <div class="panel" style="margin-bottom:0">
      <div class="panel-head"><span class="panel-title">Countries (CF Header)</span></div>
      <?php if (empty($topCountries)): ?><div class="empty">Requires CF-IPCountry header</div><?php else: ?>
      <table class="table-list">
        <tbody>
        <?php foreach ($topCountries as $row): ?>
          <tr><td><?= h($row['label']) ?></td><td class="num"><?= number_format((int) $row['pv']) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>
  </section>

  <!-- SNIPPET GENERATOR -->
  <section class="snippet-box">
    <div>
      <div class="panel-title" style="margin-bottom:4px;">Tracking Snippet (&lt; 1.5KB, Zero Cookies)</div>
      <div style="font-size:12px;color:var(--muted);">Paste inside <code>&lt;head&gt;</code> on any site you want to track:</div>
    </div>
    <div class="snippet-code" id="snippet">&lt;script defer src="<?= h($jsUrl) ?>" data-site="<?= h($siteFilter ?: 'my-site') ?>"&gt;&lt;/script&gt;</div>
    <button class="btn" onclick="navigator.clipboard.writeText(document.getElementById('snippet').innerText);this.innerText='Copied!';setTimeout(()=>this.innerText='Copy Snippet',1500)">Copy Snippet</button>
  </section>

  <footer>
    <span>Webbytics v1.0.1 · SQLite DB: <?= $dbSizeKb ?> KB · Retention: <?= RETENTION_DAYS ?> days (<?= h(TIMEZONE) ?>)</span>
    <form method="post" style="display:inline">
      <input type="hidden" name="action" value="cleanup">
      <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
      <button type="submit" class="btn btn-ghost" style="padding:4px 10px;font-size:11px;">Run Retention Cleanup</button>
    </form>
  </footer>
</div>

<script>
(function() {
  const data = <?= json_encode($seriesList) ?>;
  const svg = document.getElementById('chart');
  const tip = document.getElementById('tooltip');
  if (!data.length) return;

  const W = 1000, H = 220, padT = 16, padB = 26, padL = 10, padR = 10;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxVal = Math.max(4, ...data.map(d => Math.max(d.pv, d.uv)));

  let html = '';
  // Grid lines
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    html += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#DFDDD6" stroke-width="1" />`;
  }

  const stepX = data.length > 1 ? plotW / (data.length - 1) : plotW / 2;
  const ptsPv = [], ptsUv = [];

  data.forEach((d, idx) => {
    const x = data.length > 1 ? padL + idx * stepX : padL + plotW / 2;
    const yPv = padT + plotH - (d.pv / maxVal) * plotH;
    const yUv = padT + plotH - (d.uv / maxVal) * plotH;
    ptsPv.push(`${x},${yPv}`);
    ptsUv.push(`${x},${yUv}`);
  });

  if (data.length > 1) {
    html += `<polyline fill="none" stroke="#111111" stroke-width="2" points="${ptsPv.join(' ')}" />`;
    html += `<polyline fill="none" stroke="#E1251B" stroke-width="2" points="${ptsUv.join(' ')}" />`;
  }

  data.forEach((d, idx) => {
    const x = data.length > 1 ? padL + idx * stepX : padL + plotW / 2;
    const yPv = padT + plotH - (d.pv / maxVal) * plotH;
    const yUv = padT + plotH - (d.uv / maxVal) * plotH;
    html += `<circle cx="${x}" cy="${yPv}" r="3.5" fill="#111111" />`;
    html += `<circle cx="${x}" cy="${yUv}" r="3.5" fill="#E1251B" />`;
    html += `<rect x="${x - stepX/2}" y="0" width="${Math.max(stepX, 20)}" height="${H}" fill="transparent" data-idx="${idx}" />`;

    if (data.length <= 10 || idx === 0 || idx === data.length - 1 || idx % Math.ceil(data.length / 6) === 0) {
      html += `<text x="${x}" y="${H - 6}" font-family="IBM Plex Mono, monospace" font-size="10" fill="#666560" text-anchor="middle">${d.day.slice(5)}</text>`;
    }
  });

  svg.innerHTML = html;

  svg.addEventListener('mousemove', function(e) {
    const idx = e.target.getAttribute('data-idx');
    if (idx === null) { tip.style.display = 'none'; return; }
    const d = data[idx];
    tip.innerHTML = `${d.day} &nbsp;|&nbsp; PV: ${d.pv} &nbsp;|&nbsp; UV: ${d.uv}`;
    tip.style.display = 'block';
    const rect = svg.getBoundingClientRect();
    tip.style.left = Math.min(rect.width - 180, Math.max(0, e.clientX - rect.left + 12)) + 'px';
    tip.style.top = Math.max(0, e.clientY - rect.top - 32) + 'px';
  });
  svg.addEventListener('mouseleave', () => tip.style.display = 'none');
})();
</script>
</body>
</html>