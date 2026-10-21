<?php
declare(strict_types=1);

/*
 * Cross-platform backend launcher (Windows, Linux, macOS).
 * Checks the requirements, then serves the API on http://127.0.0.1:8088,
 * the address the extension calls. Run through start-backend.bat or start-backend.sh.
 *   php scripts/start-backend.php           check, then serve until Ctrl+C
 *   php scripts/start-backend.php --check   check only
 */

// The extension calls 8088; PHISHING_BACKEND_PORT exists only for automated tests.
define('PORT', (int) (getenv('PHISHING_BACKEND_PORT') ?: 8088));
// SHA-256 of the model evaluated on 13 October 2026 (MODEL_EVALUATION.md).
const EVALUATED_MODEL = '9778dd134afd4fa48fe705edccbc651f1290b787f3af203eed244a01c3e16f8a';

$root = dirname(__DIR__);
$backend = $root . DIRECTORY_SEPARATOR . 'phishing-mitigation-system' . DIRECTORY_SEPARATOR . 'backend';
$checkOnly = in_array('--check', $argv, true);
$problems = 0;
$say = function (string $status, string $message) use (&$problems): void {
    if ($status === 'FAIL') $problems++;
    echo str_pad("[$status]", 7) . " $message" . PHP_EOL;
};

if (PHP_VERSION_ID < 80100) $say('FAIL', 'PHP 8.1 or newer is required; this is PHP ' . PHP_VERSION . '.');
else $say('OK', 'PHP ' . PHP_VERSION . ' at ' . PHP_BINARY);

// Plain Windows PHP downloads ship mbstring switched off; enable it for the server only.
$flags = [];
if (extension_loaded('mbstring')) {
    $say('OK', 'mbstring extension loaded');
} else {
    $ext = dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'ext';
    $library = $ext . DIRECTORY_SEPARATOR . (PHP_OS_FAMILY === 'Windows' ? 'php_mbstring.dll' : 'mbstring.so');
    if (is_file($library)) {
        $flags = ['-d', "extension_dir=$ext", '-d', 'extension=mbstring'];
        $say('OK', 'mbstring will be enabled from ' . $library);
    } else {
        $say('FAIL', 'The mbstring extension is missing. Enable "extension=mbstring" in php.ini.');
    }
}
if (!extension_loaded('intl')) $say('NOTE', 'intl not loaded: internationalised domain names cannot be matched against the URL list.');

$config = require $backend . '/config/config.php';
if (!is_file($config['model_path'])) {
    $say('FAIL', "Model file missing: {$config['model_path']}");
    echo '        Copy context-20261013-normalized.json into backend/training/model/ or set PHISHING_MODEL_PATH.' . PHP_EOL;
} else {
    $hash = hash_file('sha256', $config['model_path']);
    $say($hash === EVALUATED_MODEL ? 'OK' : 'NOTE', 'Model ' . basename($config['model_path']) . ' sha256 ' . substr($hash, 0, 12) . '…'
        . ($hash === EVALUATED_MODEL ? ' (the evaluated model)' : ' (NOT the evaluated model)'));
}

$metadata = $config['lookup_directory'] . '/metadata.json';
if (!is_file($metadata)) {
    $say('NOTE', 'No known-phishing URL snapshot: only content analysis will run.');
} else {
    $snapshot = json_decode((string) file_get_contents($metadata), true)['snapshot_at'] ?? '';
    $age = ($stamp = strtotime($snapshot)) === false ? null : (time() - $stamp) / 3600;
    if ($age === null) $say('NOTE', 'URL snapshot date unreadable: the URL check will report it unavailable.');
    elseif ($age > $config['lookup_max_age_hours']) $say('NOTE', sprintf('URL snapshot is %.0f hours old (limit %d): URL checks report "stale"; content analysis still runs. Refresh with ml/src/refresh_feeds.py.', $age, $config['lookup_max_age_hours']));
    else $say('OK', sprintf('URL snapshot is %.0f hours old (usable for %.0f more hours)', $age, $config['lookup_max_age_hours'] - $age));
}

$socket = @fsockopen('127.0.0.1', PORT, $code, $message, 0.5);
if ($socket !== false) {
    fclose($socket);
    $say($checkOnly ? 'NOTE' : 'FAIL', 'Port ' . PORT . ' is already in use; the backend may already be running.');
}

if ($problems > 0) { echo PHP_EOL . 'Fix the problems above, then run this again.' . PHP_EOL; exit(1); }
if ($checkOnly) exit(0);

echo PHP_EOL . 'Backend running at http://127.0.0.1:' . PORT . '/api/classify.php - keep this window open; press Ctrl+C to stop.' . PHP_EOL;
$server = proc_open(array_merge([PHP_BINARY], $flags, ['-S', '127.0.0.1:' . PORT, '-t', $backend]), [STDIN, STDOUT, STDERR], $pipes);
exit($server === false ? 1 : proc_close($server));
