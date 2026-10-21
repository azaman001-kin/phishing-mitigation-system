<?php
declare(strict_types=1);
require __DIR__ . '/../../phishing-mitigation-system/backend/src/TextPreprocessor.php';
require __DIR__ . '/../../phishing-mitigation-system/backend/src/PhishingClassifier.php';
require __DIR__ . '/../../phishing-mitigation-system/backend/src/KnownPhishingLookup.php';
require __DIR__ . '/../../phishing-mitigation-system/backend/src/ScanService.php';
require __DIR__ . '/../../phishing-mitigation-system/backend/src/FeedbackLog.php';
function check(bool $condition, string $description): void {
    if (!$condition) throw new RuntimeException($description);
    echo "PASS: $description\n";
}
$directory = sys_get_temp_dir() . '/phishing-tests-' . bin2hex(random_bytes(5));
mkdir($directory);
try {
    $url = 'https://reported.invalid/login?ref=1#account';
    $hash = hash('sha256', $url);
    $metadata = ['snapshot_at' => date('c'), 'shards' => []];
    for ($i = 0; $i < 256; $i++) {
        $shard = sprintf('%02x', $i);
        $data = $shard === substr($hash, 0, 2) ? [$hash => ['url_key' => $url, 'sources' => ['test-provider']]] : new stdClass();
        $value = json_encode($data);
        file_put_contents("$directory/$shard.json", $value);
        $metadata['shards'][$shard] = hash('sha256', $value);
    }
    file_put_contents("$directory/metadata.json", json_encode($metadata));
    $lookup = new \App\KnownPhishingLookup($directory);
    check(\App\KnownPhishingLookup::key('https://EXAMPLE.com:443/Login?x=1#account') === 'https://example.com/Login?x=1#account', 'URL normalization preserves routing');
    check($lookup->lookup($url)['status'] === 'matched', 'known URL match');
    check($lookup->lookup('https://reported.invalid/other')['status'] === 'no_match', 'no domain-wide blocking');
    $service = new \App\ScanService($lookup, "$directory/missing.json");
    check($service->checkUrl($url)['status'] === 'phishing', 'early lookup needs no text or model');
    check($service->checkUrl('https://unknown.invalid/')['status'] === 'pending', 'lookup miss requires content, never clears page');
    check($service->scan($url, '')['source'] === 'known_url', 'known URL bypasses short text and missing model');
    $model = ['algorithm' => 'tfidf_logistic', 'features' => ['verify' => [1, 4], 'account' => [1, 4], 'welcome' => [1, -4], 'products' => [1, -4]], 'intercept' => 0, 'warning_threshold' => .75, 'clear_threshold' => .15, 'minimum_known_features' => 2];
    file_put_contents("$directory/model.json", json_encode($model));
    $service = new \App\ScanService($lookup, "$directory/model.json");
    check($service->scan('https://unknown.invalid/', 'verify account')['status'] === 'phishing', 'short phishing text can be classified');
    check($service->scan('https://unknown.invalid/', "verify\u{00A0}account")['status'] === 'phishing', 'browser NBSP preserves known content evidence');
    check($service->scan('https://unknown.invalid/', 'welcome products')['status'] === 'no_phishing_detected', 'low content score');
    check($service->scan('https://unknown.invalid/', 'account welcome')['status'] === 'inconclusive', 'uncertain content abstains');
    check($service->scan('https://unknown.invalid/', 'verify')['status'] === 'inconclusive', 'insufficient evidence abstains');
    $explained = $service->scan('https://unknown.invalid/', 'verify account welcome');
    $e = $explained['explanation'];
    $logit = log($explained['phishing_score'] / (1 - $explained['phishing_score']));
    check(abs($e['baseline'] + $e['words'] + $e['signals'] - $logit) < 1e-9, 'explanation adds up exactly to the score');
    check(array_column($e['towards_phishing'], 'label') === ['“verify”', '“account”'] && array_column($e['towards_legitimate'], 'name') === ['welcome'], 'explanation ranks evidence by direction');
    check(!isset($service->scan($url, '')['explanation']), 'known-URL verdicts carry no content explanation');
    $log = new \App\FeedbackLog("$directory/feedback/reports.jsonl");
    $first = $log->append(['page_url' => 'https://a.invalid/', 'correction' => 'legitimate', 'page_text' => "naïve\ntext"]);
    $second = $log->append(['page_url' => 'https://b.invalid/', 'correction' => 'phishing']);
    $lines = array_map(fn($l) => json_decode($l, true, 512, JSON_THROW_ON_ERROR), file("$directory/feedback/reports.jsonl", FILE_IGNORE_NEW_LINES));
    check(count($lines) === 2 && $lines[0]['id'] === $first && $lines[1]['id'] === $second && $lines[0]['page_text'] === "naïve\ntext", 'feedback log appends one JSON report per line');
    $metadata['snapshot_at'] = '2000-01-01T00:00:00Z';
    file_put_contents("$directory/metadata.json", json_encode($metadata));
    check($service->scan($url, 'welcome products')['lookup']['status'] === 'stale', 'stale feed falls back to content');
    $metadata['snapshot_at'] = date('c');
    file_put_contents("$directory/metadata.json", json_encode($metadata));
    file_put_contents($directory . '/' . substr($hash, 0, 2) . '.json', '{}');
    check($lookup->lookup($url)['status'] === 'unavailable', 'corrupt shard cannot silently clear URL');
} finally {
    foreach (glob("$directory/feedback/*") as $file) unlink($file);
    if (is_dir("$directory/feedback")) rmdir("$directory/feedback");
    foreach (glob("$directory/*") as $file) unlink($file);
    rmdir($directory);
}
