<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';
require_once __DIR__ . '/../src/ScanLogger.php';
require_once __DIR__ . '/../src/TrustedSites.php';
require_once __DIR__ . '/../src/KnownPhishingLookup.php';

use App\TextPreprocessor;
use App\PhishingClassifier;
use App\ScanLogger;
use App\TrustedSites;
use App\KnownPhishingLookup;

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
// Destinations of the page's password/card forms (the extension never sends typed values)
$formTargets = array_values(array_filter(
    array_slice(is_array($input['form_targets'] ?? null) ? $input['form_targets'] : [], 0, 20),
    fn ($t) => is_string($t) && strlen($t) <= 2048
));

// Step 1: confirmed phishing links (PhishTank/OpenPhish) are blocked by address.
// Step 2: well-known sites are cleared by address before any text is read,
//         unless a password/card form there sends data to an untrusted website.
// Step 3: everything else goes to the Naive Bayes classifier.
$known = (new KnownPhishingLookup(__DIR__ . '/../data/known_phishing'))->lookup($pageUrl);
if ($known['status'] === 'matched') {
    $response = ['status' => 'phishing', 'label' => 'phishing', 'confidence' => 1.0, 'source' => 'known_url', 'providers' => $known['providers']];
} elseif (($trusted = new TrustedSites(__DIR__ . '/../config/trusted_domains.txt'))->isTrusted($pageUrl)) {
    $leak = $trusted->untrustedFormTarget($formTargets);
    $response = $leak === null
        ? ['status' => 'safe', 'label' => 'legitimate', 'confidence' => 1.0, 'source' => 'trusted_list']
        : ['status' => 'phishing', 'label' => 'phishing', 'confidence' => 1.0, 'source' => 'trusted_site_form', 'form_destination' => $leak];
} else {
    $tokens = (new TextPreprocessor())->preprocess($pageText);

    if (count($tokens) < 20) {
        $response = ['status' => 'inconclusive', 'label' => 'inconclusive', 'confidence' => 0.0, 'source' => 'model'];
    } else {
        $modelPath = __DIR__ . '/../training/model/model.json';
        try {
            $result = (new PhishingClassifier($modelPath))->classify($tokens);
            $isPhishing = $result['label'] === 'phishing' && $result['confidence'] >= PhishingClassifier::WARNING_THRESHOLD;
            $response = [
                'status'     => $isPhishing ? 'phishing' : 'safe',
                'label'      => $result['label'],
                'confidence' => $result['confidence'],
                'source'     => 'model',
            ];
        } catch (\RuntimeException $e) {
            http_response_code(503);
            echo json_encode(['status' => 'error', 'message' => 'Model not trained yet. Run training/train.php.']);
            exit;
        }
    }
}

// Persist scan result to MySQL scan_log table (defensive catch so DB never blocks API)
try {
    (new ScanLogger())->logResult($pageUrl, $response['label'], (float) $response['confidence'], strlen($pageText));
} catch (\Throwable $e) {
    error_log('Scan logging failed: ' . $e->getMessage());
}

echo json_encode($response);

