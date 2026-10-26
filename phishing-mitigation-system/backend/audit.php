<?php
declare(strict_types=1);

/**
 * AI-Powered Real-Time Phishing Mitigation System
 * Threat Intelligence & Audit Log Dashboard
 * 
 * Fulfills Objective (iv) and Chapter 2.2.2 ("MySQL for Threat Intelligence").
 */

$configFile = __DIR__ . '/config/config.php';
$dbConnected = false;
$errorMessage = null;
$logs = [];
$reports = [];
$reportsError = null;
$stats = [
    'total'        => 0,
    'phishing'     => 0,
    'legitimate'   => 0,
    'inconclusive' => 0,
    'avg_conf'     => 0.0,
];

$filter = $_GET['filter'] ?? 'all';
$search = trim($_GET['search'] ?? '');

if (file_exists($configFile)) {
    $c = require $configFile;
    try {
        $pdo = new PDO(
            "mysql:host={$c['db_host']};dbname={$c['db_name']};charset=utf8mb4",
            $c['db_user'],
            $c['db_pass'],
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]
        );
        $dbConnected = true;

        // Fetch aggregate statistics
        $statsStmt = $pdo->query("
            SELECT 
                COUNT(*) as total_scans,
                SUM(CASE WHEN classification = 'phishing' THEN 1 ELSE 0 END) as phishing_count,
                SUM(CASE WHEN classification = 'legitimate' THEN 1 ELSE 0 END) as legitimate_count,
                SUM(CASE WHEN classification = 'inconclusive' THEN 1 ELSE 0 END) as inconclusive_count,
                AVG(confidence) as avg_confidence
            FROM scan_log
        ");
        $statRow = $statsStmt->fetch();
        if ($statRow) {
            $stats['total']        = (int)($statRow['total_scans'] ?? 0);
            $stats['phishing']     = (int)($statRow['phishing_count'] ?? 0);
            $stats['legitimate']   = (int)($statRow['legitimate_count'] ?? 0);
            $stats['inconclusive'] = (int)($statRow['inconclusive_count'] ?? 0);
            $stats['avg_conf']     = (float)($statRow['avg_confidence'] ?? 0.0);
        }

        // Fetch filtered logs
        $query = "SELECT id, url, classification, confidence, text_length, scanned_at FROM scan_log WHERE 1=1";
        $params = [];

        if (in_array($filter, ['phishing', 'legitimate', 'inconclusive'], true)) {
            $query .= " AND classification = :filter";
            $params[':filter'] = $filter;
        }

        if ($search !== '') {
            $query .= " AND url LIKE :search";
            $params[':search'] = '%' . $search . '%';
        }

        $query .= " ORDER BY scanned_at DESC, id DESC LIMIT 100";
        $stmt = $pdo->prepare($query);
        $stmt->execute($params);
        $logs = $stmt->fetchAll();

        // "This page is safe" reports from the extension (table added in database/schema.sql)
        try {
            $reports = $pdo->query(
                "SELECT id, url, model_label, model_confidence, CHAR_LENGTH(page_text) AS text_length, reported_at
                 FROM mistake_report ORDER BY reported_at DESC, id DESC LIMIT 50"
            )->fetchAll();
        } catch (PDOException $e) {
            $reportsError = 'Run database/schema.sql again to create the mistake_report table.';
        }

    } catch (PDOException $e) {
        $errorMessage = $e->getMessage();
    }
} else {
    $errorMessage = "Configuration file config/config.php not found.";
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Threat Intelligence Audit Logs — Phishing Mitigation System</title>
  <style>

    :root {
      color-scheme: dark;
      --bg-main: #0b0d12;
      --bg-card: #12161e;
      --bg-card-hover: #1b212c;
      --border-color: #262d39;
      --text-primary: #e9edf5;
      --text-secondary: #a1aabc;
      --text-muted: #8994a8;
      --accent-blue: #94b2ff;
      --accent-red: #f29a98;
      --accent-green: #88cdb4;
      --accent-amber: #e9c582;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg-main);
      color: var(--text-primary);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      padding: 40px 32px 64px;
    }
    button, input, a { -webkit-tap-highlight-color: transparent; }
    a { color: inherit; }
    a:focus-visible, input:focus-visible, .table-container:focus-visible {
      outline: 2px solid var(--accent-blue);
      outline-offset: 4px;
    }
    .container { max-width: 1320px; margin: 0 auto; }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 24px;
      margin-bottom: 32px;
    }
    .brand { display: flex; gap: 16px; align-items: center; min-width: 0; }
    .brand-symbol {
      flex: 0 0 48px;
      height: 48px;
      border: 1px solid #35415b;
      border-radius: 14px;
      background: #171e2d;
      display: grid;
      place-items: center;
      color: #a9c0ff;
    }
    .brand-symbol svg { width: 25px; height: 25px; }
    .brand-eyebrow {
      display: flex;
      align-items: center;
      gap: 9px;
      color: var(--text-secondary);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: .08em;
      text-transform: uppercase;
      margin-bottom: 5px;
    }
    .brand-badge {
      padding: 2px 7px;
      border: 1px solid #323b4c;
      border-radius: 5px;
      font-size: 11px;
      letter-spacing: .03em;
      color: #b5bfd0;
      white-space: nowrap;
    }
    .brand-title {
      font-size: 29px;
      font-weight: 650;
      letter-spacing: -.035em;
      line-height: 1.25;
    }
    .brand-meta { color: var(--text-secondary); font-size: 13px; margin-top: 6px; }
    .refresh-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      gap: 9px;
      min-height: 40px;
      padding: 9px 14px;
      background: #191f2a;
      border: 1px solid #343e50;
      border-radius: 9px;
      color: #d8dfec;
      font-size: 13px;
      font-weight: 550;
      text-decoration: none;
      transition: background .15s, border-color .15s;
    }
    .refresh-btn svg { width: 15px; height: 15px; color: #b9c5da; }
    .refresh-btn:hover { background: #222b3a; border-color: #53617a; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 32px;
    }
    .kpi-card {
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 18px 20px;
    }
    .kpi-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 16px; }
    .kpi-label { color: #b0b9ca; font-size: 12px; font-weight: 500; line-height: 18px; }
    .kpi-dot { width: 7px; height: 7px; border-radius: 50%; flex: 0 0 7px; background: var(--text-muted); }
    .kpi-value { color: #f0f3f9; font-size: 34px; font-weight: 550; letter-spacing: -.045em; line-height: 1.15; font-variant-numeric: tabular-nums; }
    .kpi-hint { color: var(--text-muted); margin-top: 7px; font-size: 11px; }
    .kpi-neutral { background: var(--accent-blue); }
    .kpi-danger { background: var(--accent-red); }
    .kpi-success { background: var(--accent-green); }
    .kpi-amber { background: var(--accent-amber); }
    .log-section {
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 14px;
      overflow: hidden;
      margin-top: 24px;
      box-shadow: 0 8px 28px -22px #000;
    }
    .section-heading { padding: 22px 24px 18px; }
    .section-heading h2 { font-size: 16px; font-weight: 600; letter-spacing: -.015em; line-height: 1.4; }
    .section-heading p { color: var(--text-secondary); font-size: 12px; margin-top: 5px; max-width: 760px; }
    .filter-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 14px;
      padding: 0 24px 20px;
    }
    .filter-group { display: flex; flex-wrap: wrap; gap: 4px; padding: 4px; background: #0b0f16; border: 1px solid #242c39; border-radius: 9px; }
    .filter-chip {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 32px;
      padding: 6px 12px;
      border: 1px solid transparent;
      border-radius: 6px;
      color: var(--text-secondary);
      font-size: 12px;
      font-weight: 500;
      white-space: nowrap;
      text-decoration: none;
      transition: background .15s, color .15s;
    }
    .filter-chip:hover { background: #1b2433; color: #e1e7f2; }
    .filter-chip.active { background: #23324f; border-color: #354c76; color: #c9d9ff; box-shadow: 0 1px 3px #0003; }
    .search-form { width: 270px; max-width: 100%; }
    .search-wrap { position: relative; display: block; }
    .search-wrap svg { position: absolute; top: 50%; left: 12px; transform: translateY(-50%); width: 15px; height: 15px; color: #8e9bb1; pointer-events: none; }
    .search-input {
      appearance: none;
      min-height: 40px;
      width: 100%;
      padding: 9px 12px 9px 36px;
      border: 1px solid #323c4e;
      border-radius: 8px;
      background: #0d1119;
      color: #e1e7f2;
      font: inherit;
      font-size: 12px;
      transition: border-color .15s;
    }
    .search-input::placeholder { color: #8d98ac; opacity: 1; }
    .search-input:hover { border-color: #485670; }
    .search-input:focus { border-color: #8caaff; }
    .table-container { width: 100%; overflow-x: auto; overscroll-behavior-x: contain; }
    table { width: 100%; min-width: 960px; border-collapse: collapse; table-layout: fixed; text-align: left; font-size: 13px; }
    th {
      background: #161c27;
      border-top: 1px solid var(--border-color);
      border-bottom: 1px solid #303949;
      padding: 12px 18px;
      color: #a1aec4;
      font-size: 11px;
      text-transform: uppercase;
      font-weight: 600;
      letter-spacing: .065em;
      line-height: 1.4;
      white-space: nowrap;
    }
    th:first-child, td:first-child { padding-left: 24px; }
    th:last-child, td:last-child { padding-right: 24px; }
    td { height: 64px; padding: 15px 18px; color: #dbe2ee; border-bottom: 1px solid #252d3a; vertical-align: middle; }
    tbody tr:last-child td { border-bottom: none; }
    tbody tr:hover td { background: #181f2b; }
    td:first-child { color: #8e9bb0; font-size: 12px; font-variant-numeric: tabular-nums; }
    td small { color: #a7b2c6; font-size: 12px; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .badge { display: inline-flex; align-items: center; gap: 6px; padding: 4px 8px; border-radius: 5px; border: 1px solid; font-size: 11px; font-weight: 550; letter-spacing: .025em; line-height: 1.5; white-space: nowrap; }
    .badge::before { content: ""; display: inline-block; width: 4px; height: 4px; border-radius: 50%; background: currentColor; }
    .badge-phishing { background: #2a1b21; color: var(--accent-red); border-color: #53313a; }
    .badge-legitimate { background: #172722; color: var(--accent-green); border-color: #2b4a3e; }
    .badge-inconclusive { background: #2a251b; color: var(--accent-amber); border-color: #4b402b; }
    .confidence-cell { white-space: nowrap; font-variant-numeric: tabular-nums; }
    .confidence-cell strong { font-size: 12px; font-weight: 550; color: #c4cede; }
    .conf-bar-bg { width: 48px; height: 4px; display: inline-block; vertical-align: middle; overflow: hidden; border-radius: 3px; margin-right: 8px; background: #293242; }
    .conf-bar-fill { height: 100%; border-radius: inherit; }
    .url-cell { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #b8c8e7; font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace; font-size: 12px; }
    .empty-state { height: 140px; padding: 40px 24px !important; text-align: center; color: var(--text-secondary) !important; font-size: 13px !important; white-space: normal; }
    .alert-error { background: #261b20; border: 1px solid #623943; border-radius: 10px; padding: 16px 20px; margin-bottom: 24px; color: #f1b8b7; line-height: 1.7; }
    .alert-error small { color: #c7a7ad; font-size: 12px; }
    .visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0; }
    @media (max-width: 1120px) {
      .kpi-card { padding: 17px 15px; }
      .kpi-label { font-size: 11px; }
      .kpi-value { font-size: 30px; }
      .kpi-hint { font-size: 10px; }
    }
    @media (max-width: 860px) {
      body { padding: 28px 20px 48px; }
      .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .kpi-card { padding: 18px; }
      .kpi-label { font-size: 12px; }
      .kpi-hint { font-size: 11px; }
      .filter-bar { align-items: stretch; }
      .search-form { flex: 1 1 220px; }
      .brand-title { font-size: 26px; }
    }
    @media (max-width: 580px) {
      body { padding: 24px 14px 36px; }
      header { align-items: flex-start; flex-wrap: wrap; gap: 18px; margin-bottom: 24px; }
      .brand { gap: 12px; }
      .brand-symbol { flex-basis: 40px; height: 40px; border-radius: 11px; }
      .brand-symbol svg { width: 22px; height: 22px; }
      .brand-eyebrow { font-size: 9px; gap: 6px; }
      .brand-badge { font-size: 9px; }
      .brand-title { font-size: 25px; }
      .brand-meta { font-size: 12px; max-width: 260px; }
      .refresh-btn { margin-left: 52px; }
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 24px; }
      .kpi-card { padding: 16px; }
      .kpi-card:last-child { grid-column: 1 / -1; }
      .kpi-top { margin-bottom: 12px; }
      .kpi-value { font-size: 29px; }
      .section-heading { padding: 20px 16px 16px; }
      .filter-bar { padding: 0 16px 16px; gap: 12px; }
      .filter-group { width: 100%; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .filter-chip { padding: 7px; }
      .search-form { width: 100%; flex-basis: 100%; }
      .log-section { border-radius: 12px; }
    }
    @media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <span class="brand-symbol" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 4.3 3.1 7.6 7.5 9.5 4.4-1.9 7.5-5.2 7.5-9.5V6L12 3Z"/><path d="m8.5 12 2.3 2.3 4.7-4.8"/></svg>
        </span>
        <div>
          <div class="brand-eyebrow">Phishing mitigation <span class="brand-badge">UNN CS 2026</span></div>
          <h1 class="brand-title">Audit dashboard</h1>
          <p class="brand-meta">Scan history, verdicts and reported mistakes.</p>
        </div>
      </div>
      <a href="?" class="refresh-btn">
        <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M16.5 6.7A7 7 0 1 0 17 12M16.5 3v4h-4"/></svg>
        Refresh data
      </a>
    </header>

    <?php if ($errorMessage): ?>
      <div class="alert-error">
        <strong>Database Notice:</strong> <?= htmlspecialchars($errorMessage) ?><br>
        <small>Ensure MySQL is running in Laragon and `database/schema.sql` has been imported into `phishing_mitigation`.</small>
      </div>
    <?php endif; ?>

    <!-- KPI Metric Cards -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-top"><div class="kpi-label">Total scans</div><span class="kpi-dot kpi-neutral" aria-hidden="true"></span></div>
        <div class="kpi-value"><?= number_format($stats['total']) ?></div>
        <p class="kpi-hint">Recorded scan requests</p>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><div class="kpi-label">Phishing verdicts</div><span class="kpi-dot kpi-danger" aria-hidden="true"></span></div>
        <div class="kpi-value"><?= number_format($stats['phishing']) ?></div>
        <p class="kpi-hint">Flagged in scan history</p>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><div class="kpi-label">Legitimate verdicts</div><span class="kpi-dot kpi-success" aria-hidden="true"></span></div>
        <div class="kpi-value"><?= number_format($stats['legitimate']) ?></div>
        <p class="kpi-hint">Classified as legitimate</p>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><div class="kpi-label">Inconclusive</div><span class="kpi-dot kpi-amber" aria-hidden="true"></span></div>
        <div class="kpi-value"><?= number_format($stats['inconclusive']) ?></div>
        <p class="kpi-hint">Insufficient page text</p>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><div class="kpi-label">Mean confidence</div><span class="kpi-dot" aria-hidden="true"></span></div>
        <div class="kpi-value"><?= number_format($stats['avg_conf'] * 100, 1) ?>%</div>
        <p class="kpi-hint">Across recorded verdicts</p>
      </div>
    </div>

    <section class="log-section" aria-labelledby="scan-history-title">
      <div class="section-heading">
        <h2 id="scan-history-title">Scan history</h2>
        <p>Review recorded verdicts and the pages that were inspected.</p>
      </div>
    <!-- Filter & Search Controls -->
    <div class="filter-bar">
      <div class="filter-group">
        <a href="?filter=all&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'all' ? 'active' : '' ?>">All Scans</a>
        <a href="?filter=phishing&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'phishing' ? 'active' : '' ?>">Phishing Only</a>
        <a href="?filter=legitimate&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'legitimate' ? 'active' : '' ?>">Legitimate Only</a>
        <a href="?filter=inconclusive&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'inconclusive' ? 'active' : '' ?>">Inconclusive</a>
      </div>

      <form method="GET" action="" class="search-form" role="search">
        <input type="hidden" name="filter" value="<?= htmlspecialchars($filter) ?>" />
        <label class="search-wrap">
          <span class="visually-hidden">Search scanned URLs</span>
          <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><circle cx="8.6" cy="8.6" r="5.6"/><path d="m13 13 4 4"/></svg>
          <input type="text" name="search" class="search-input" placeholder="Search URLs..." value="<?= htmlspecialchars($search) ?>" />
        </label>
      </form>
    </div>

    <!-- Scan Logs Table -->
    <div class="table-container" tabindex="0">
      <table>
        <thead>
          <tr>
            <th style="width: 76px;">ID</th>
            <th style="width: 154px;">Verdict</th>
            <th style="width: 158px;">Confidence</th>
            <th>Scanned URL</th>
            <th style="width: 116px;">Text length</th>
            <th style="width: 188px;">Scanned at (UTC)</th>
          </tr>
        </thead>
        <tbody>
          <?php if (empty($logs)): ?>
            <tr>
              <td colspan="6" class="empty-state">
                No scan records found. Start browsing or test using simulated pages to view live audit entries.
              </td>
            </tr>
          <?php else: ?>
            <?php foreach ($logs as $log): 
              $confPct = round(((float)$log['confidence']) * 100, 1);
              $barColor = $log['classification'] === 'phishing' ? 'var(--accent-red)' : ($log['classification'] === 'legitimate' ? 'var(--accent-green)' : 'var(--accent-amber)');
            ?>
              <tr>
                <td>#<?= htmlspecialchars((string)$log['id']) ?></td>
                <td>
                  <span class="badge badge-<?= htmlspecialchars($log['classification']) ?>">
                    <?= htmlspecialchars(strtoupper($log['classification'])) ?>
                  </span>
                </td>
                <td class="confidence-cell">
                  <div class="conf-bar-bg">
                    <div class="conf-bar-fill" style="width: <?= min(100, max(0, $confPct)) ?>%; background: <?= $barColor ?>;"></div>
                  </div>
                  <strong><?= $confPct ?>%</strong>
                </td>
                <td class="url-cell" title="<?= htmlspecialchars($log['url']) ?>">
                  <?= htmlspecialchars($log['url']) ?>
                </td>
                <td><?= number_format((int)$log['text_length']) ?> chars</td>
                <td><small><?= htmlspecialchars($log['scanned_at']) ?></small></td>
              </tr>
            <?php endforeach; ?>
          <?php endif; ?>
        </tbody>
      </table>
    </div>

    </section>

    <section class="log-section" aria-labelledby="reported-mistakes-title">
      <div class="section-heading">
        <h2 id="reported-mistakes-title">Reported mistakes</h2>
        <p>Pages marked safe by users after a phishing warning. Retained for manual review.</p>
      </div>
    <div class="table-container" tabindex="0">
      <table>
        <thead>
          <tr>
            <th style="width: 76px;">ID</th>
            <th style="width: 154px;">Model verdict</th>
            <th style="width: 158px;">Confidence</th>
            <th>Reported URL</th>
            <th style="width: 116px;">Text saved</th>
            <th style="width: 188px;">Reported at (UTC)</th>
          </tr>
        </thead>
        <tbody>
          <?php if ($reportsError !== null || empty($reports)): ?>
            <tr>
              <td colspan="6" class="empty-state"><?= htmlspecialchars($reportsError ?? 'No reported mistakes yet.') ?></td>
            </tr>
          <?php else: ?>
            <?php foreach ($reports as $report): ?>
              <tr>
                <td>#<?= htmlspecialchars((string)$report['id']) ?></td>
                <td>
                  <span class="badge badge-<?= htmlspecialchars($report['model_label']) ?>">
                    <?= htmlspecialchars(strtoupper($report['model_label'])) ?>
                  </span>
                </td>
                <td><strong><?= round(((float)$report['model_confidence']) * 100, 1) ?>%</strong></td>
                <td class="url-cell" title="<?= htmlspecialchars($report['url']) ?>"><?= htmlspecialchars($report['url']) ?></td>
                <td><?= number_format((int)$report['text_length']) ?> chars</td>
                <td><small><?= htmlspecialchars($report['reported_at']) ?></small></td>
              </tr>
            <?php endforeach; ?>
          <?php endif; ?>
        </tbody>
      </table>
    </div>
    </section>
  </div>
</body>
</html>
