<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';

use App\TextPreprocessor;

$pre = new TextPreprocessor();

ini_set('memory_limit', '2G');

// Features seen in fewer documents than this are dropped: they are too rare to
// carry reliable evidence and would bloat the model file.
const MIN_DOC_FREQ = 3;

$counts      = ['phishing' => [], 'legitimate' => []];
$classTotals = ['phishing' => 0.0, 'legitimate' => 0.0];
$docCounts   = ['phishing' => 0, 'legitimate' => 0];

// Feature extraction: binarized document occurrences, one file at a time
foreach (['phishing', 'legitimate'] as $class) {
    foreach (glob(__DIR__ . "/corpus/{$class}/*.txt") as $file) {
        $content = file_get_contents($file);
        if ($content === false || trim($content) === '') {
            continue;
        }
        $docCounts[$class]++;
        foreach (array_unique($pre->preprocess($content)) as $token) {
            $counts[$class][$token] = ($counts[$class][$token] ?? 0) + 1;
        }
    }
}

if ($docCounts['phishing'] === 0 || $docCounts['legitimate'] === 0) {
    fwrite(STDERR, "Need at least one .txt file in both corpus/phishing and corpus/legitimate.\n");
    exit(1);
}

$vocab = [];
foreach ($counts['phishing'] + $counts['legitimate'] as $token => $_) {
    $df = ($counts['phishing'][$token] ?? 0) + ($counts['legitimate'][$token] ?? 0);
    if ($df >= MIN_DOC_FREQ) {
        $vocab[$token] = true;
    }
}
foreach (['phishing', 'legitimate'] as $class) {
    $counts[$class] = array_intersect_key($counts[$class], $vocab);
    $classTotals[$class] = (float) array_sum($counts[$class]);
}

$total = $docCounts['phishing'] + $docCounts['legitimate'];

$model = [
    'counts'       => $counts,
    // Each class uses its own feature total as the Laplace denominator (Section 3.4.6)
    'class_totals' => $classTotals,
    'vocab'        => $vocab,
    'vocab_size'   => count($vocab),
    'priors'       => [
        'phishing'   => $docCounts['phishing'] / $total,
        'legitimate' => $docCounts['legitimate'] / $total,
    ],
    'trained_at'   => date('c'),
    'sample_count' => $total,
];

$modelDir = __DIR__ . '/model';
if (!is_dir($modelDir)) {
    mkdir($modelDir, 0755, true);
}
file_put_contents($modelDir . '/model.json', json_encode($model));

echo "===============================================================\n";
echo " Phishing Mitigation System — Optimized Naive Bayes Trainer   \n";
echo "===============================================================\n";
echo "Total Training Documents: {$total}\n";
echo "  - Phishing Samples:     " . $docCounts['phishing'] . " (" . round($model['priors']['phishing'] * 100, 1) . "%)\n";
echo "  - Legitimate Samples:   " . $docCounts['legitimate'] . " (" . round($model['priors']['legitimate'] * 100, 1) . "%)\n";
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
