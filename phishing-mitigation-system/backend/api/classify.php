<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';
require_once __DIR__ . '/../src/ScanLogger.php';

use App\TextPreprocessor;
use App\PhishingClassifier;
use App\ScanLogger;

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *'); // scope this to your extension ID before your final demo
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$input    = json_decode(file_get_contents('php://input'), true) ?? [];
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

echo json_encode($response);

// Send the response now, log afterward — matches the async, non-blocking
// ScanLogger design in the Class Diagram.
if (function_exists('fastcgi_finish_request')) {
    fastcgi_finish_request();
} else {
    // Laragon's default Apache + mod_php doesn't support fastcgi_finish_request.
    if (ob_get_level() > 0) {
        ob_end_flush();
    }
    flush();
}

(new ScanLogger())->logResult($pageUrl, $response['label'], (float) $response['confidence'], strlen($pageText));
