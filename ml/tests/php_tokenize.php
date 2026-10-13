<?php
/**
 * Read JSON strings from stdin and return tokens from the PHP preprocessor.
 * Support both nested and flattened backend layouts.
 */
declare(strict_types=1);

$candidates = [
    __DIR__ . '/../../backend/src/TextPreprocessor.php',
    __DIR__ . '/../../phishing-mitigation-system/backend/src/TextPreprocessor.php',
];

$preprocessorPath = null;
foreach ($candidates as $candidate) {
    if (file_exists($candidate)) {
        $preprocessorPath = $candidate;
        break;
    }
}

if ($preprocessorPath === null) {
    fwrite(STDERR, "Could not locate TextPreprocessor.php. Looked in:\n  "
        . implode("\n  ", $candidates) . "\n");
    exit(1);
}

require_once $preprocessorPath;

use App\TextPreprocessor;

$inputs = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);

$pre = new TextPreprocessor();
$out = array_map(fn(string $s): array => $pre->preprocess($s), $inputs);

echo json_encode($out, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
