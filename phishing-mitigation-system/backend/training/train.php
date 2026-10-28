<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';

use App\TextPreprocessor;
use App\PhishingClassifier;

$pre = new TextPreprocessor();

ini_set('memory_limit', '2G');

const MIN_DOC_FREQ = 3;

function buildModel(array $counts, array $docCounts): array
{
    $vocab = [];
    foreach ($counts['phishing'] + $counts['legitimate'] as $token => $_) {
        $df = ($counts['phishing'][$token] ?? 0) + ($counts['legitimate'][$token] ?? 0);
        if ($df >= MIN_DOC_FREQ) {
            $vocab[$token] = true;
        }
    }
    $classTotals = [];
    foreach (['phishing', 'legitimate'] as $class) {
        $counts[$class] = array_intersect_key($counts[$class], $vocab);
        $classTotals[$class] = (float) array_sum($counts[$class]);
    }
    $total = $docCounts['phishing'] + $docCounts['legitimate'];
    return [
        'counts'       => $counts,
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
}

// Fit Platt scaling to held-out scores using Newton's method.
function fitPlatt(array $scores, array $isPhishing): array
{
    [$a, $b] = [0.01, 0.0];
    for ($iteration = 0; $iteration < 100; $iteration++) {
        [$ga, $gb, $haa, $hab, $hbb] = [0.0, 0.0, 0.0, 0.0, 0.0];
        foreach ($scores as $i => $s) {
            $p = 1 / (1 + exp(-max(-700.0, min(700.0, $a * $s + $b))));
            $d = $p - ($isPhishing[$i] ? 1.0 : 0.0);
            $w = max($p * (1 - $p), 1e-9);
            $ga += $d * $s; $gb += $d;
            $haa += $w * $s * $s; $hab += $w * $s; $hbb += $w;
        }
        $det = $haa * $hbb - $hab * $hab;
        if ($det <= 0) {
            break;
        }
        $stepA = ($hbb * $ga - $hab * $gb) / $det;
        $stepB = ($haa * $gb - $hab * $ga) / $det;
        $a -= $stepA; $b -= $stepB;
        if (abs($stepA) < 1e-9 && abs($stepB) < 1e-9) {
            break;
        }
    }
    return ['a' => $a, 'b' => $b];
}

$counts    = ['phishing' => [], 'legitimate' => []];
$docCounts = ['phishing' => 0, 'legitimate' => 0];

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

$model = buildModel($counts, $docCounts);
$total = $model['sample_count'];
$vocab = $model['vocab'];
$classTotals = $model['class_totals'];
$counts = $model['counts'];

// Hold out entire websites to keep calibration separate from training.
$bundle = __DIR__ . '/datasets/phreshphish_training.jsonl.gz';
if (is_file($bundle) && function_exists('gzopen')) {
    $heldOut = [];
    $calCounts = ['phishing' => [], 'legitimate' => []];
    $calDocs = ['phishing' => 0, 'legitimate' => 0];
    $in = gzopen($bundle, 'rb');
    while (($line = gzgets($in)) !== false) {
        $row = json_decode($line, true);
        if (!is_array($row) || trim($row['text'] ?? '') === '' || !isset($calDocs[$row['label'] ?? ''])) {
            continue;
        }
        $tokens = array_values(array_unique($pre->preprocess($row['text'])));
        $host = strtolower((string) parse_url($row['url'] ?? '', PHP_URL_HOST));
        if (crc32($host) % 5 === 0) {
            if (count($tokens) >= 20) {
                $heldOut[] = [$tokens, $row['label'] === 'phishing'];
            }
            continue;
        }
        $calDocs[$row['label']]++;
        foreach ($tokens as $token) {
            $calCounts[$row['label']][$token] = ($calCounts[$row['label']][$token] ?? 0) + 1;
        }
    }
    gzclose($in);
    $calClassifier = new PhishingClassifier(buildModel($calCounts, $calDocs));
    unset($calCounts);
    $scores = array_map(fn ($item) => $calClassifier->logOdds($item[0]), $heldOut);
    $model['calibration'] = fitPlatt($scores, array_column($heldOut, 1)) + ['held_out_pages' => count($heldOut)];
} else {
    fwrite(STDERR, "Warning: datasets/phreshphish_training.jsonl.gz or zlib missing; model saved without calibration.\n");
}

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
echo "Total Document Features:  Phishing=" . (int)$classTotals['phishing'] . ", Legitimate=" . (int)$classTotals['legitimate'] . "\n";
if (isset($model['calibration'])) {
    printf("Calibration (Platt):      a=%.5f  b=%.4f  fitted on %d held-out pages\n", $model['calibration']['a'], $model['calibration']['b'], $model['calibration']['held_out_pages']);
}
echo "\n";

arsort($counts['phishing']);
$topPhishing = array_slice($counts['phishing'], 0, 12, true);
echo "Top Phishing Indicator Features:\n";
foreach ($topPhishing as $word => $cnt) {
    printf("  %-24s : %d documents\n", $word, (int)$cnt);
}

arsort($counts['legitimate']);
$topLegit = array_slice($counts['legitimate'], 0, 12, true);
echo "\nTop Legitimate Indicator Features:\n";
foreach ($topLegit as $word => $cnt) {
    printf("  %-24s : %d documents\n", $word, (int)$cnt);
}

echo "\nModel successfully compiled and saved to: backend/training/model/model.json\n";
