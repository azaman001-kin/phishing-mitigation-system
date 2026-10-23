<?php
declare(strict_types=1);

/**
 * AI-Powered Real-Time Phishing Mitigation System
 * Academic Evaluation & Benchmark Suite
 * 
 * Fulfills Objective (v) of Chapter 1 & provides empirical validation for Chapter 4.
 * Evaluates the Naive Bayes classifier via Stratified K-Fold Cross-Validation,
 * calculating Accuracy, Precision, Recall, Specificity, F1-Score, and Inference Latency.
 */

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';

use App\TextPreprocessor;
use App\PhishingClassifier;

$pre = new TextPreprocessor();

ini_set('memory_limit', '3G');

function loadDataset(TextPreprocessor $pre): array
{
    $dataset = [];
    $phishingDir = __DIR__ . '/corpus/phishing';
    $legitimateDir = __DIR__ . '/corpus/legitimate';

    foreach (glob($phishingDir . '/*.txt') as $file) {
        $content = file_get_contents($file);
        if ($content !== false && trim($content) !== '') {
            $dataset[] = [
                'filename' => basename($file),
                'true_label' => 'phishing',
                'tokens' => array_values(array_unique($pre->preprocess($content))),
            ];
        }
    }

    foreach (glob($legitimateDir . '/*.txt') as $file) {
        $content = file_get_contents($file);
        if ($content !== false && trim($content) !== '') {
            $dataset[] = [
                'filename' => basename($file),
                'true_label' => 'legitimate',
                'tokens' => array_values(array_unique($pre->preprocess($content))),
            ];
        }
    }

    return $dataset;
}

function trainFoldModel(array $trainSamples, string $tmpPath): void
{
    $counts = ['phishing' => [], 'legitimate' => []];
    $classDocCounts = ['phishing' => 0, 'legitimate' => 0];

    foreach ($trainSamples as $sample) {
        $class = $sample['true_label'];
        $classDocCounts[$class]++;
        foreach ($sample['tokens'] as $token) {
            $counts[$class][$token] = ($counts[$class][$token] ?? 0) + 1;
        }
    }

    // Same rules as train.php: drop rare features, per-class Laplace denominators
    $vocab = [];
    foreach ($counts['phishing'] + $counts['legitimate'] as $token => $_) {
        if (($counts['phishing'][$token] ?? 0) + ($counts['legitimate'][$token] ?? 0) >= 3) {
            $vocab[$token] = true;
        }
    }
    $classTotals = [];
    foreach (['phishing', 'legitimate'] as $class) {
        $counts[$class] = array_intersect_key($counts[$class], $vocab);
        $classTotals[$class] = (float) array_sum($counts[$class]);
    }

    $totalDocs = count($trainSamples);

    $model = [
        'counts' => $counts,
        'class_totals' => $classTotals,
        'vocab' => $vocab,
        'vocab_size' => count($vocab),
        'priors' => [
            'phishing' => $classDocCounts['phishing'] / $totalDocs,
            'legitimate' => $classDocCounts['legitimate'] / $totalDocs,
        ],
        'trained_at' => date('c'),
        'sample_count' => $totalDocs,
    ];

    // Fold models reuse the calibration that train.php fitted on held-out websites.
    $trained = json_decode((string) @file_get_contents(__DIR__ . '/model/model.json'), true);
    if (isset($trained['calibration'])) {
        $model['calibration'] = $trained['calibration'];
    }

    file_put_contents($tmpPath, json_encode($model));
}

$dataset = loadDataset($pre);
$totalSamples = count($dataset);

if ($totalSamples === 0) {
    fwrite(STDERR, "No dataset samples found in corpus.\n");
    exit(1);
}

// Separate classes for stratified splitting
$phishingList = array_values(array_filter($dataset, fn($s) => $s['true_label'] === 'phishing'));
$legitList = array_values(array_filter($dataset, fn($s) => $s['true_label'] === 'legitimate'));

shuffle($phishingList);
shuffle($legitList);

$kFolds = 5;
$tp = 0; // True Positives: Phishing correctly identified
$tn = 0; // True Negatives: Legitimate correctly identified
$fp = 0; // False Positives: Legitimate classified as Phishing
$fn = 0; // False Negatives: Phishing classified as Legitimate

$latencies = [];
$tmpModelFile = sys_get_temp_dir() . '/eval_model_' . uniqid() . '.json';

echo "======================================================================\n";
echo "   EMPIRICAL SYSTEM EVALUATION (UNN B.Sc. PROJECT REPORT - CHAPTER 4) \n";
echo "======================================================================\n";
echo "Dataset Size:        {$totalSamples} documents\n";
echo "  - Phishing:        " . count($phishingList) . " samples\n";
echo "  - Legitimate:      " . count($legitList) . " samples\n";
echo "Validation Scheme:   {$kFolds}-Fold Stratified Cross Validation\n";
echo "Decision Threshold:  Confidence >= " . PhishingClassifier::WARNING_THRESHOLD . " for Phishing verdict\n";
echo "----------------------------------------------------------------------\n";

for ($fold = 0; $fold < $kFolds; $fold++) {
    $testSet = [];
    $trainSet = [];

    // Stratified split for phishing
    foreach ($phishingList as $idx => $sample) {
        if ($idx % $kFolds === $fold) {
            $testSet[] = $sample;
        } else {
            $trainSet[] = $sample;
        }
    }

    // Stratified split for legitimate
    foreach ($legitList as $idx => $sample) {
        if ($idx % $kFolds === $fold) {
            $testSet[] = $sample;
        } else {
            $trainSet[] = $sample;
        }
    }

    // Train on training partition
    trainFoldModel($trainSet, $tmpModelFile);
    $classifier = new PhishingClassifier($tmpModelFile);

    // Evaluate on test partition
    foreach ($testSet as $testDoc) {
        $start = microtime(true);
        $result = $classifier->classify($testDoc['tokens']);
        $elapsed = (microtime(true) - $start) * 1000; // ms
        $latencies[] = $elapsed;

        // Same threshold as api/classify.php
        $verdict = ($result['label'] === 'phishing' && $result['confidence'] >= PhishingClassifier::WARNING_THRESHOLD) ? 'phishing' : 'legitimate';

        if ($testDoc['true_label'] === 'phishing') {
            if ($verdict === 'phishing') {
                $tp++;
            } else {
                $fn++;
            }
        } else { // True label is legitimate
            if ($verdict === 'legitimate') {
                $tn++;
            } else {
                $fp++;
            }
        }
    }
}

if (file_exists($tmpModelFile)) {
    unlink($tmpModelFile);
}

// Compute Metrics
$accuracy    = ($tp + $tn) / ($tp + $tn + $fp + $fn);
$precision   = ($tp + $fp) > 0 ? $tp / ($tp + $fp) : 0.0;
$recall      = ($tp + $fn) > 0 ? $tp / ($tp + $fn) : 0.0;
$specificity = ($tn + $fp) > 0 ? $tn / ($tn + $fp) : 0.0;
$f1Score     = ($precision + $recall) > 0 ? 2 * ($precision * $recall) / ($precision + $recall) : 0.0;
$avgLatency  = count($latencies) > 0 ? array_sum($latencies) / count($latencies) : 0.0;

echo "CONFUSION MATRIX:\n";
echo "---------------------------------------------------------\n";
printf("                      Predicted Phishing | Predicted Legitimate\n");
printf("Actual Phishing     : %18d | %20d (Total: %d)\n", $tp, $fn, $tp + $fn);
printf("Actual Legitimate   : %18d | %20d (Total: %d)\n", $fp, $tn, $fp + $tn);
echo "---------------------------------------------------------\n\n";

echo "PERFORMANCE METRICS:\n";
echo "---------------------------------------------------------\n";
printf("  • Accuracy          : %6.2f%%\n", $accuracy * 100);
printf("  • Precision         : %6.2f%%\n", $precision * 100);
printf("  • Recall (Sensitivity): %6.2f%%\n", $recall * 100);
printf("  • Specificity       : %6.2f%%\n", $specificity * 100);
printf("  • F1-Score          : %6.4f\n",   $f1Score);
printf("  • Mean Latency      : %6.3f ms per document\n", $avgLatency);
echo "---------------------------------------------------------\n";

echo "\nDISSERTATION TABLE SUMMARY (Copy-pasteable for Chapter 4 Report):\n";
echo "| Metric | Value |\n";
echo "| :--- | :--- |\n";
printf("| True Positives (TP) | %d |\n", $tp);
printf("| True Negatives (TN) | %d |\n", $tn);
printf("| False Positives (FP) | %d |\n", $fp);
printf("| False Negatives (FN) | %d |\n", $fn);
printf("| Classification Accuracy | %.2f%% |\n", $accuracy * 100);
printf("| Precision | %.2f%% |\n", $precision * 100);
printf("| Recall (Sensitivity) | %.2f%% |\n", $recall * 100);
printf("| F1-Score | %.4f |\n", $f1Score);
printf("| Average Inference Time | %.2f ms |\n", $avgLatency);
echo "======================================================================\n";
