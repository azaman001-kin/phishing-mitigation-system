<?php
declare(strict_types=1);

/**
 * Downloads the current lists of confirmed phishing links from OpenPhish and
 * PhishTank and rebuilds the lookup used by api/classify.php
 * (data/known_phishing/). Only the providers are contacted, never the listed
 * phishing websites.
 *
 * If a provider fails (PhishTank sometimes answers HTTP 429 "too many
 * requests"), its last good download is kept. Links from a download older than
 * 48 hours are ignored by the backend, so run this on the day of a demo.
 *
 * Usage: php training/refresh_feeds.php
 */

require_once __DIR__ . '/../src/KnownPhishingLookup.php';

use App\KnownPhishingLookup;

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Run from the command line: php training/refresh_feeds.php\n");
}

ini_set('memory_limit', '1G');

const SOURCES = [
    'OpenPhish' => ['url' => 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt', 'file' => 'openphish.txt'],
    'PhishTank' => ['url' => 'https://data.phishtank.com/data/online-valid.json.gz', 'file' => 'phishtank.json.gz'],
];
const USER_AGENT = 'FinalYearPhishingMitigationResearch/1.0';

$feedDir = __DIR__ . '/../data/feeds';
$lookupDir = __DIR__ . '/../data/known_phishing';
foreach ([$feedDir, $lookupDir] as $dir) {
    if (!is_dir($dir)) {
        mkdir($dir, 0755, true);
    }
}

/** Writes a file completely before it replaces the old one. */
function writeAtomically(string $path, string $data): void
{
    if (file_put_contents($path . '.tmp', $data) !== strlen($data) || !rename($path . '.tmp', $path)) {
        throw new RuntimeException("Could not write {$path}");
    }
}

/**
 * Parses a provider download into [url => target].
 * Throws when the content is not a valid list.
 */
function parseFeed(string $name, string $raw): array
{
    $links = [];
    if ($name === 'OpenPhish') {
        foreach (preg_split('/\r?\n/', trim($raw)) as $line) {
            $line = trim($line);
            if ($line !== '') {
                $links[$line] = null;
            }
        }
    } else {
        $json = gzdecode($raw);
        $rows = $json === false ? null : json_decode($json, true);
        if (!is_array($rows)) {
            throw new RuntimeException('not a PhishTank JSON list');
        }
        foreach ($rows as $row) {
            if (is_array($row) && ($row['verified'] ?? '') === 'yes' && ($row['online'] ?? '') === 'yes' && is_string($row['url'] ?? null)) {
                $links[$row['url']] = is_string($row['target'] ?? null) ? $row['target'] : null;
            }
        }
    }
    $valid = array_filter(array_keys($links), fn ($u) => preg_match('#^https?://#i', (string) $u));
    if (count($links) === 0 || count($valid) < 0.9 * count($links)) {
        throw new RuntimeException('list is empty or mostly invalid');
    }
    return $links;
}

$statePath = $feedDir . '/sources.json';
$state = is_file($statePath) ? (json_decode((string) file_get_contents($statePath), true) ?: []) : [];
$context = stream_context_create(['http' => [
    'timeout' => 120,
    'user_agent' => USER_AGENT,
    'follow_location' => 1,
    'ignore_errors' => false,
]]);

// 1. Download each provider; keep the last good copy when one fails.
foreach (SOURCES as $name => $source) {
    echo "Downloading {$name} ... ";
    $raw = @file_get_contents($source['url'], false, $context);
    try {
        if ($raw === false) {
            $status = isset($http_response_header[0]) ? $http_response_header[0] : 'no response';
            throw new RuntimeException("download failed ({$status})");
        }
        $count = count(parseFeed($name, $raw));
        writeAtomically($feedDir . '/' . $source['file'], $raw);
        $state[$name] = ['fetched_at' => time(), 'links' => $count];
        echo "{$count} links\n";
    } catch (Throwable $e) {
        echo "FAILED: {$e->getMessage()}";
        echo isset($state[$name]) ? sprintf(" — keeping copy from %s\n", gmdate('Y-m-d H:i', $state[$name]['fetched_at']) . ' UTC') : " — no earlier copy\n";
    }
}
writeAtomically($statePath, json_encode($state, JSON_PRETTY_PRINT));

// 2. Rebuild the lookup from the latest good copy of each provider.
$shards = [];
foreach (SOURCES as $name => $source) {
    $path = $feedDir . '/' . $source['file'];
    if (!isset($state[$name]) || !is_file($path)) {
        continue;
    }
    foreach (parseFeed($name, (string) file_get_contents($path)) as $url => $target) {
        $key = KnownPhishingLookup::key((string) $url);
        if ($key === null) {
            continue;
        }
        $hash = hash('sha256', $key);
        $entry = &$shards[substr($hash, 0, 2)][$hash];
        $entry['url'] = $key;
        $entry['sources'] = array_values(array_unique(array_merge($entry['sources'] ?? [], [$name])));
        if ($target !== null && $target !== 'Other') {
            $entry['target'] = $target;
        }
        unset($entry);
    }
}

if ($shards === []) {
    fwrite(STDERR, "No provider list is available yet; nothing was built.\n");
    exit(1);
}

$meta = ['built_at' => time(), 'sources' => $state, 'shards' => []];
foreach ($shards as $shard => $items) {
    $json = json_encode($items, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    writeAtomically("{$lookupDir}/{$shard}.json", $json);
    $meta['shards'][$shard] = hash('sha256', $json);
}
foreach (glob("{$lookupDir}/*.json") as $old) {
    $shard = basename($old, '.json');
    if ($shard !== 'metadata' && !isset($meta['shards'][$shard])) {
        unlink($old);
    }
}
// Metadata last: the backend reads it to know which shards are complete.
writeAtomically("{$lookupDir}/metadata.json", json_encode($meta, JSON_PRETTY_PRINT));

$total = array_sum(array_map('count', $shards));
echo "\nLookup rebuilt: {$total} known phishing addresses.\n";
foreach ($state as $name => $source) {
    $hours = (time() - $source['fetched_at']) / 3600;
    printf("  %-10s %6d links, downloaded %s UTC%s\n", $name, $source['links'], gmdate('Y-m-d H:i', $source['fetched_at']),
        $hours > KnownPhishingLookup::MAX_AGE_HOURS ? '  (older than 48 h: ignored until refreshed)' : '');
}
