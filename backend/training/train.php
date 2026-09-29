<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';

use App\TextPreprocessor;

$pre = new TextPreprocessor();

function loadDocs(string $dir, TextPreprocessor $pre): array
{
    $docs = [];
    foreach (glob($dir . '/*.txt') as $file) {
        $docs[] = $pre->preprocess(file_get_contents($file));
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
$classTotals = ['phishing' => 0, 'legitimate' => 0];
$vocab       = [];

foreach (['phishing' => $phishing, 'legitimate' => $legitimate] as $class => $docs) {
    foreach ($docs as $tokens) {
        foreach ($tokens as $token) {
            $counts[$class][$token] = ($counts[$class][$token] ?? 0) + 1;
            $classTotals[$class]++;
            $vocab[$token] = true;
        }
    }
}

$total = count($phishing) + count($legitimate);

$model = [
    'counts'       => $counts,
    'class_totals' => $classTotals,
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
file_put_contents($modelDir . '/model.json', json_encode($model));

echo "Trained on {$total} documents ";
echo "(" . count($phishing) . " phishing, " . count($legitimate) . " legitimate). ";
echo "Vocabulary: " . count($vocab) . " tokens. Model saved to training/model/model.json" . PHP_EOL;
