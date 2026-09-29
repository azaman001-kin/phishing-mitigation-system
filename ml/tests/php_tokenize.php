<?php
/**
 * Parity harness, PHP side. Reads a JSON array of strings on stdin and writes
 * a JSON array of token arrays on stdout.
 *
 * This calls the real TextPreprocessor rather than a copy, so the harness keeps
 * telling the truth if that file ever changes. Nothing in backend/ is modified.
 *
 * The path is resolved against both repository layouts: the nested one still on
 * main, and the flattened one proposed in the structure PR. That keeps this
 * harness working whichever way that PR lands.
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
