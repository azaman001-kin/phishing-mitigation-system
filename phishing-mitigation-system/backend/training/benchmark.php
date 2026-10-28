<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/TextPreprocessor.php';
require_once __DIR__ . '/../src/PhishingClassifier.php';
require_once __DIR__ . '/../src/TrustedSites.php';

use App\TextPreprocessor;
use App\PhishingClassifier;
use App\TrustedSites;

ini_set('memory_limit', '1G');

$pre = new TextPreprocessor();
$classifier = new PhishingClassifier(__DIR__ . '/model/model.json');
$trusted = new TrustedSites(__DIR__ . '/../config/trusted_domains.txt');

$in = gzopen(__DIR__ . '/datasets/phreshphish_benchmark.jsonl.gz', 'rb');
$results = [
    'phishing'   => ['phishing' => 0, 'safe' => 0, 'inconclusive' => 0],
    'legitimate' => ['phishing' => 0, 'safe' => 0, 'inconclusive' => 0],
];

while (($line = gzgets($in)) !== false) {
    $row = json_decode($line, true);
    $tokens = $pre->preprocess($row['text']);
    if ($trusted->isTrusted($row['url'])) {
        $status = 'safe';
    } elseif (count($tokens) < 20) {
        $status = 'inconclusive';
    } else {
        $r = $classifier->classify($tokens);
        $status = ($r['label'] === 'phishing' && $r['confidence'] >= PhishingClassifier::WARNING_THRESHOLD) ? 'phishing' : 'safe';
    }
    $results[$row['label']][$status]++;
}
gzclose($in);

$tp = $results['phishing']['phishing'];
$fn = $results['phishing']['safe'] + $results['phishing']['inconclusive'];
$fp = $results['legitimate']['phishing'];
$tn = $results['legitimate']['safe'] + $results['legitimate']['inconclusive'];

echo "INDEPENDENT BENCHMARK (pages and websites unseen in training)\n";
printf("Pages: %d phishing, %d legitimate\n\n", $tp + $fn, $fp + $tn);
printf("                     Warned | Not warned (inconclusive)\n");
printf("Actual phishing   : %7d | %6d (%d)\n", $tp, $fn, $results['phishing']['inconclusive']);
printf("Actual legitimate : %7d | %6d (%d)\n\n", $fp, $tn, $results['legitimate']['inconclusive']);
printf("Accuracy                  : %6.2f%%\n", 100 * ($tp + $tn) / ($tp + $tn + $fp + $fn));
printf("Precision                 : %6.2f%%\n", 100 * $tp / max(1, $tp + $fp));
printf("Recall (phishing caught)  : %6.2f%%\n", 100 * $tp / max(1, $tp + $fn));
printf("False-warning rate        : %6.2f%%\n", 100 * $fp / max(1, $fp + $tn));
printf("F1-score                  : %6.4f\n", 2 * $tp / max(1, 2 * $tp + $fp + $fn));
