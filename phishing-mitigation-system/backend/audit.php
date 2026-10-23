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
      --bg-main: #0b0f19;
      --bg-card: #111827;
      --bg-card-hover: #1f2937;
      --border-color: #1f2937;
      --text-primary: #f9fafb;
      --text-secondary: #9ca3af;
      --text-muted: #6b7280;
      --accent-blue: #3b82f6;
      --accent-red: #ef4444;
      --accent-green: #10b981;
      --accent-amber: #f59e0b;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: var(--bg-main);
      color: var(--text-primary);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
      padding: 24px;
      line-height: 1.5;
    }
    .container {
      max-width: 1200px;
      margin: 0 auto;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 24px;
      border-bottom: 1px solid var(--border-color);
      padding-bottom: 16px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .brand-badge {
      background: rgba(59, 130, 246, 0.15);
      border: 1px solid rgba(59, 130, 246, 0.3);
      color: var(--accent-blue);
      padding: 6px 12px;
      border-radius: 8px;
      font-weight: 700;
      font-size: 14px;
    }
    .brand-title {
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
    }
    .brand-meta {
      font-size: 12px;
      color: var(--text-secondary);
    }
    .refresh-btn {
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      color: var(--text-primary);
      padding: 8px 16px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 13px;
      text-decoration: none;
      transition: all 0.15s ease;
    }
    .refresh-btn:hover {
      background: var(--bg-card-hover);
      border-color: #374151;
    }

    /* KPI Grid */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .kpi-card {
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 16px 20px;
    }
    .kpi-label {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      font-weight: 600;
      margin-bottom: 4px;
    }
    .kpi-value {
      font-size: 28px;
      font-weight: 700;
    }
    .kpi-danger { color: var(--accent-red); }
    .kpi-success { color: var(--accent-green); }
    .kpi-neutral { color: var(--accent-blue); }
    .kpi-amber { color: var(--accent-amber); }

    /* Filter & Search Bar */
    .filter-bar {
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 14px 18px;
      margin-bottom: 24px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
    }
    .filter-group {
      display: flex;
      gap: 8px;
    }
    .filter-chip {
      padding: 6px 14px;
      border-radius: 6px;
      font-size: 13px;
      text-decoration: none;
      color: var(--text-secondary);
      background: var(--bg-main);
      border: 1px solid var(--border-color);
      transition: all 0.15s ease;
    }
    .filter-chip:hover {
      color: var(--text-primary);
      border-color: #4b5563;
    }
    .filter-chip.active {
      background: var(--accent-blue);
      color: #fff;
      border-color: var(--accent-blue);
      font-weight: 600;
    }
    .search-input {
      background: var(--bg-main);
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 6px 14px;
      color: var(--text-primary);
      font-size: 13px;
      min-width: 260px;
    }
    .search-input:focus {
      outline: none;
      border-color: var(--accent-blue);
    }

    /* Table */
    .table-container {
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
      font-size: 13px;
    }
    th {
      background: #0d131f;
      padding: 12px 18px;
      color: var(--text-muted);
      text-transform: uppercase;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.05em;
      border-bottom: 1px solid var(--border-color);
    }
    td {
      padding: 14px 18px;
      border-bottom: 1px solid var(--border-color);
      color: var(--text-primary);
      vertical-align: middle;
    }
    tr:last-child td {
      border-bottom: none;
    }
    tr:hover td {
      background: rgba(255, 255, 255, 0.015);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
    }
    .badge-phishing {
      background: rgba(239, 68, 68, 0.15);
      color: #f87171;
      border: 1px solid rgba(239, 68, 68, 0.35);
    }
    .badge-legitimate {
      background: rgba(16, 185, 129, 0.15);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.35);
    }
    .badge-inconclusive {
      background: rgba(107, 114, 128, 0.15);
      color: #9ca3af;
      border: 1px solid rgba(107, 114, 128, 0.35);
    }
    .conf-bar-bg {
      width: 90px;
      height: 6px;
      background: #1f2937;
      border-radius: 3px;
      overflow: hidden;
      display: inline-block;
      vertical-align: middle;
      margin-right: 8px;
    }
    .conf-bar-fill {
      height: 100%;
      border-radius: 3px;
    }
    .url-cell {
      max-width: 440px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: #93c5fd;
      font-family: monospace;
    }
    .empty-state {
      padding: 48px;
      text-align: center;
      color: var(--text-muted);
    }
    .alert-error {
      background: rgba(239, 68, 68, 0.1);
      border: 1px solid var(--accent-red);
      color: #fca5a5;
      padding: 16px;
      border-radius: 8px;
      margin-bottom: 20px;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <span class="brand-badge">UNN CS 2026</span>
        <div>
          <h1 class="brand-title">Threat Intelligence & Audit Log Dashboard</h1>
          <p class="brand-meta">AI-Powered Real-Time Phishing Mitigation System — Persistent Scan Log Review</p>
        </div>
      </div>
      <div>
        <a href="?" class="refresh-btn">⟳ Refresh Data</a>
      </div>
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
        <div class="kpi-label">Total Sites Scanned</div>
        <div class="kpi-value kpi-neutral"><?= number_format($stats['total']) ?></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Phishing Threats Blocked</div>
        <div class="kpi-value kpi-danger"><?= number_format($stats['phishing']) ?></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Legitimate Sites Verified</div>
        <div class="kpi-value kpi-success"><?= number_format($stats['legitimate']) ?></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Inconclusive (&lt;20 tokens)</div>
        <div class="kpi-value kpi-amber"><?= number_format($stats['inconclusive']) ?></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Mean Confidence</div>
        <div class="kpi-value"><?= number_format($stats['avg_conf'] * 100, 1) ?>%</div>
      </div>
    </div>

    <!-- Filter & Search Controls -->
    <div class="filter-bar">
      <div class="filter-group">
        <a href="?filter=all&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'all' ? 'active' : '' ?>">All Scans</a>
        <a href="?filter=phishing&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'phishing' ? 'active' : '' ?>">Phishing Only</a>
        <a href="?filter=legitimate&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'legitimate' ? 'active' : '' ?>">Legitimate Only</a>
        <a href="?filter=inconclusive&search=<?= urlencode($search) ?>" class="filter-chip <?= $filter === 'inconclusive' ? 'active' : '' ?>">Inconclusive</a>
      </div>

      <form method="GET" action="">
        <input type="hidden" name="filter" value="<?= htmlspecialchars($filter) ?>" />
        <input type="text" name="search" class="search-input" placeholder="Search URL..." value="<?= htmlspecialchars($search) ?>" />
      </form>
    </div>

    <!-- Scan Logs Table -->
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th style="width: 60px;">ID</th>
            <th style="width: 140px;">Verdict</th>
            <th style="width: 170px;">Posterior Confidence</th>
            <th>Scanned Webpage URL</th>
            <th style="width: 110px;">Text Length</th>
            <th style="width: 170px;">Scanned At (UTC)</th>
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
                <td>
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

    <!-- User-reported mistakes ("This page is safe") -->
    <h2 style="font-size: 16px; margin: 28px 0 4px 0;">Reported Mistakes</h2>
    <p style="color: var(--text-secondary); font-size: 13px; margin-bottom: 12px;">
      Pages users marked as safe after a phishing warning. Review them by hand; genuine mistakes can be added to the legitimate training corpus.
    </p>
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th style="width: 60px;">ID</th>
            <th style="width: 140px;">Model Verdict</th>
            <th style="width: 120px;">Confidence</th>
            <th>Reported Webpage URL</th>
            <th style="width: 110px;">Text Saved</th>
            <th style="width: 170px;">Reported At (UTC)</th>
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
  </div>
</body>
</html>
