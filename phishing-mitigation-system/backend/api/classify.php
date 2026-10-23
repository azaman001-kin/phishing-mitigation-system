<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';
require_once __DIR__ . '/../src/ScanLogger.php';

use App\TextPreprocessor;
use App\PhishingClassifier;
use App\ScanLogger;

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$rawInput = file_get_contents('php://input');
$input    = json_decode($rawInput, true) ?? [];
$pageText = (string) ($input['page_text'] ?? '');
$pageUrl  = (string) ($input['page_url'] ?? '');

$tokens = (new TextPreprocessor())->preprocess($pageText);

if (count($tokens) < 20) {
    $response = ['status' => 'inconclusive', 'label' => 'inconclusive', 'confidence' => 0.0];
} else {
    $modelPath = __DIR__ . '/../training/model/model.json';
    try {
        $result = (new PhishingClassifier($modelPath))->classify($tokens);
        $status = ($result['label'] === 'phishing' && $result['confidence'] >= 0.70) ? 'phishing' : 'safe';
        $response = ['status' => $status, 'label' => $result['label'], 'confidence' => $result['confidence']];
    } catch (\RuntimeException $e) {
        http_response_code(503);
        echo json_encode(['status' => 'error', 'message' => 'Model not trained yet. Run training/train.php.']);
        exit;
    }
}

// Persist scan result to MySQL scan_log table (defensive catch so DB never blocks API)
try {
    (new ScanLogger())->logResult($pageUrl, $response['label'], (float) $response['confidence'], strlen($pageText));
} catch (\Throwable $e) {
    error_log('Scan logging failed: ' . $e->getMessage());
}

echo json_encode($response);

