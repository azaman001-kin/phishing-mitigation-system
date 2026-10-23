<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';

use App\TextPreprocessor;

$pre = new TextPreprocessor();

function loadDocs(string $dir, TextPreprocessor $pre): array
{
    $docs = [];
    foreach (glob($dir . '/*.txt') as $file) {
        $content = file_get_contents($file);
        if ($content !== false && trim($content) !== '') {
            $docs[] = $pre->preprocess($content);
        }
    }
    return $docs;
}

$phishingDir   = __DIR__ . '/corpus/phishing';
$legitimateDir = __DIR__ . '/corpus/legitimate';

$phishing   = loadDocs($phishingDir, $pre);
$legitimate = loadDocs($legitimateDir, $pre);

if (count($phishing) === 0 || count($legitimate) === 0) {
    fwrite(STDERR, "Need at least one .txt file in both corpus/phishing and corpus/legitimate.\n");
    exit(1);
}

$counts      = ['phishing' => [], 'legitimate' => []];
$classTotals = ['phishing' => 0.0, 'legitimate' => 0.0];
$vocab       = [];

// Feature extraction: Binarized document occurrences to eliminate length distortion
foreach (['phishing' => $phishing, 'legitimate' => $legitimate] as $class => $docs) {
    foreach ($docs as $tokens) {
        $unique = array_unique($tokens);
        foreach ($unique as $token) {
            $counts[$class][$token] = ($counts[$class][$token] ?? 0.0) + 1.0;
            $classTotals[$class] += 1.0;
            $vocab[$token] = true;
        }
    }
}

$total = count($phishing) + count($legitimate);

// Equalize Laplace denominator totals across classes to eliminate length bias
$avgTotal = ($classTotals['phishing'] + $classTotals['legitimate']) / 2.0;
$balancedTotals = [
    'phishing'   => $avgTotal,
    'legitimate' => $avgTotal,
];

$model = [
    'counts'       => $counts,
    'class_totals' => $balancedTotals,
    'raw_totals'   => $classTotals,
    'vocab'        => $vocab,
    'vocab_size'   => count($vocab),
    'priors'       => [
        'phishing'   => count($phishing) / $total,
        'legitimate' => count($legitimate) / $total,
    ],
    'trained_at'   => date('c'),
    'sample_count' => $total,
];

$modelDir = __DIR__ . '/model';
if (!is_dir($modelDir)) {
    mkdir($modelDir, 0755, true);
}
file_put_contents($modelDir . '/model.json', json_encode($model, JSON_PRETTY_PRINT));

echo "===============================================================\n";
echo " Phishing Mitigation System — Optimized Naive Bayes Trainer   \n";
echo "===============================================================\n";
echo "Total Training Documents: {$total}\n";
echo "  - Phishing Samples:     " . count($phishing) . " (" . round($model['priors']['phishing'] * 100, 1) . "%)\n";
echo "  - Legitimate Samples:   " . count($legitimate) . " (" . round($model['priors']['legitimate'] * 100, 1) . "%)\n";
echo "Vocabulary Size:          " . count($vocab) . " unique features (unigrams & bigrams)\n";
echo "Total Document Features:  Phishing=" . (int)$classTotals['phishing'] . ", Legitimate=" . (int)$classTotals['legitimate'] . "\n\n";

// Display Top 12 Discriminative Terms for Phishing
arsort($counts['phishing']);
$topPhishing = array_slice($counts['phishing'], 0, 12, true);
echo "Top Phishing Indicator Features:\n";
foreach ($topPhishing as $word => $cnt) {
    printf("  %-24s : %d documents\n", $word, (int)$cnt);
}

// Display Top 12 Discriminative Terms for Legitimate
arsort($counts['legitimate']);
$topLegit = array_slice($counts['legitimate'], 0, 12, true);
echo "\nTop Legitimate Indicator Features:\n";
foreach ($topLegit as $word => $cnt) {
    printf("  %-24s : %d documents\n", $word, (int)$cnt);
}

echo "\nModel successfully compiled and saved to: backend/training/model/model.json\n";
