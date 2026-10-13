<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';
require_once __DIR__ . '/../src/KnownPhishingLookup.php';
require_once __DIR__ . '/../src/ScanService.php';
require_once __DIR__ . '/../src/ScanLogger.php';

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); echo json_encode(['status' => 'error', 'message' => 'POST required']); exit; }
$body = file_get_contents('php://input', false, null, 0, 2_000_001);
if (strlen($body) > 2_000_000) { http_response_code(413); echo json_encode(['status' => 'error', 'message' => 'Page content too large']); exit; }
try {
    $input = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
    $mode = is_array($input) ? ($input['mode'] ?? 'content') : null;
    if (!is_array($input) || !in_array($mode, ['url', 'content'], true)
        || ($mode === 'content' && !is_string($input['page_text'] ?? null))
        || !is_string($input['page_url'] ?? null)
        || !preg_match('/^https?:\/\//i', $input['page_url']) || !parse_url($input['page_url'], PHP_URL_HOST)) {
        throw new \InvalidArgumentException('Expected page_text and an HTTP(S) page_url');
    }
    if (isset($input['page_context']) && (!is_array($input['page_context']) || !\App\PageFeatures::valid($input['page_context'])
        || array_diff(array_keys($input['page_context']), array_merge(['version'], \App\PageFeatures::COUNTS)))) {
        throw new \InvalidArgumentException('Invalid page context');
    }
} catch (\Throwable $e) {
    http_response_code(400); echo json_encode(['status' => 'error', 'message' => 'Invalid scan request']); exit;
}
$config = require __DIR__ . '/../config/config.php';
try {
    $service = new \App\ScanService(new \App\KnownPhishingLookup($config['lookup_directory'], $config['lookup_max_age_hours']), $config['model_path']);
    $response = $mode === 'url' ? $service->checkUrl($input['page_url']) : $service->scan($input['page_url'], $input['page_text'], $input['page_context'] ?? null);
} catch (\Throwable $e) {
    error_log('Classification failed: ' . $e->getMessage());
    http_response_code(503); echo json_encode(['status' => 'error', 'message' => 'Classification is temporarily unavailable']); exit;
}
echo json_encode($response);
if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
else { if (ob_get_level() > 0) ob_end_flush(); flush(); }
try {
    if ($mode === 'content' || $response['status'] === 'phishing') {
        (new \App\ScanLogger())->logResult($input['page_url'], $response['label'], (float) ($response['confidence'] ?? 0), strlen($input['page_text'] ?? ''));
    }
} catch (\Throwable $e) {
    error_log('Scan logging unavailable: ' . $e->getMessage());
}
