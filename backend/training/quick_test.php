<?php
declare(strict_types=1);

// Quick sanity check you can run right after training, before the
// extension or database exist:
//   php training/quick_test.php "Your account will be suspended, verify now"

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';

use App\TextPreprocessor;
use App\PhishingClassifier;

$text = $argv[1] ?? 'Your account will be suspended unless you verify your password immediately';

$tokens = (new TextPreprocessor())->preprocess($text);
echo "Tokens (" . count($tokens) . "): " . implode(', ', $tokens) . PHP_EOL;

if (count($tokens) < 20) {
    echo "Below the 20-token minimum — would be marked inconclusive in the real system." . PHP_EOL;
}

$result = (new PhishingClassifier(__DIR__ . '/model/model.json'))->classify($tokens);
echo "Label: {$result['label']}  Confidence: {$result['confidence']}" . PHP_EOL;
