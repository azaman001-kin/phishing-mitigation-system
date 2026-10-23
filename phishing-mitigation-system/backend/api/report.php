<?php
declare(strict_types=1);

/**
 * Receives "This page is safe" reports from the extension's warning screen and
 * stores them in the mistake_report table for the team to review.
 *
 * POST JSON: {page_url, page_text, model_label, model_confidence}
 * Reply:     {status: "recorded", id} or {status: "error", message}
 */

require_once __DIR__ . '/../src/ScanLogger.php';
require_once __DIR__ . '/../src/MistakeReport.php';

use App\MistakeReport;
use App\ScanLogger;

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'POST required']);
    exit;
}

const MAX_TEXT_CHARS = 20000;

$input = json_decode((string) file_get_contents('php://input', false, null, 0, 1_000_000), true);
$url = is_array($input) ? ($input['page_url'] ?? null) : null;
$label = is_array($input) ? ($input['model_label'] ?? null) : null;
$confidence = is_array($input) ? ($input['model_confidence'] ?? null) : null;
$text = is_array($input) ? ($input['page_text'] ?? '') : null;

if (!is_string($url) || strlen($url) > 4096 || !preg_match('#^https?://#i', $url) || !parse_url($url, PHP_URL_HOST)
    || !in_array($label, ['phishing', 'legitimate', 'inconclusive'], true)
    || !is_numeric($confidence) || $confidence < 0 || $confidence > 1
    || !is_string($text)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Invalid report']);
    exit;
}

try {
    $report = new MistakeReport(
        (new ScanLogger())->getDbConnection(),
        $url,
        $label,
        (float) $confidence,
        mb_substr($text, 0, MAX_TEXT_CHARS)
    );
    $report->save();
} catch (\Throwable $e) {
    error_log('Mistake report failed: ' . $e->getMessage());
    http_response_code(503);
    echo json_encode(['status' => 'error', 'message' => 'Reports are temporarily unavailable']);
    exit;
}

echo json_encode(['status' => 'recorded', 'id' => $report->id]);
