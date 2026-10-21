<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/PageFeatures.php';
require_once __DIR__ . '/../src/FeedbackLog.php';

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); echo json_encode(['status' => 'error', 'message' => 'POST required']); exit; }
$body = file_get_contents('php://input', false, null, 0, 2_000_001);
if (strlen($body) > 2_000_000) { http_response_code(413); echo json_encode(['status' => 'error', 'message' => 'Report too large']); exit; }
try {
    $input = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
    $verdict = is_array($input) ? ($input['verdict'] ?? null) : null;
    $score = is_array($verdict) ? ($verdict['phishing_score'] ?? null) : null;
    $context = is_array($input) ? ($input['page_context'] ?? null) : null;
    if (!is_array($input) || !is_string($input['page_url'] ?? null) || strlen($input['page_url']) > 4096
        || !preg_match('/^https?:\/\//i', $input['page_url']) || !parse_url($input['page_url'], PHP_URL_HOST)
        || !in_array($input['correction'] ?? null, ['legitimate', 'phishing'], true)
        || !is_array($verdict) || !in_array($verdict['status'] ?? null, ['phishing', 'no_phishing_detected', 'inconclusive'], true)
        || !in_array($verdict['source'] ?? null, ['known_url', 'content_model'], true)
        || ($score !== null && (!is_numeric($score) || $score < 0 || $score > 1))
        || !is_string($input['page_text'] ?? '') || mb_strlen($input['page_text'] ?? '') > 150000
        || !is_string($input['note'] ?? '') || mb_strlen($input['note'] ?? '') > 500
        || ($context !== null && (!is_array($context) || !\App\PageFeatures::valid($context)
            || array_diff(array_keys($context), array_merge(['version'], \App\PageFeatures::COUNTS))))) {
        throw new \InvalidArgumentException('Invalid report');
    }
} catch (\Throwable $e) {
    http_response_code(400); echo json_encode(['status' => 'error', 'message' => 'Invalid report']); exit;
}
$config = require __DIR__ . '/../config/config.php';
try {
    $model = is_file($config['model_path']) ? hash_file('sha256', $config['model_path']) : null;
    $id = (new \App\FeedbackLog($config['feedback_path']))->append([
        'page_url' => $input['page_url'], 'correction' => $input['correction'],
        'verdict' => ['status' => $verdict['status'], 'source' => $verdict['source'],
            'phishing_score' => $score === null ? null : (float) $score,
            'algorithm' => is_string($verdict['algorithm'] ?? null) ? $verdict['algorithm'] : null],
        'page_text' => $input['page_text'] ?? '', 'page_context' => $context, 'note' => $input['note'] ?? '',
        'model_sha256' => $model,
    ]);
} catch (\Throwable $e) {
    error_log('Report logging failed: ' . $e->getMessage());
    http_response_code(503); echo json_encode(['status' => 'error', 'message' => 'Reports are temporarily unavailable']); exit;
}
echo json_encode(['status' => 'recorded', 'id' => $id]);
