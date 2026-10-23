<?php
declare(strict_types=1);

namespace App;

/**
 * Checks a page address against confirmed phishing links from PhishTank and
 * OpenPhish (built by training/refresh_feeds.php into data/known_phishing/).
 *
 * Exact-address lookup: a match means the address was reported and verified;
 * no match only means "not known", so the page still goes to the classifier.
 * A provider's links are used only while its download is under 48 hours old.
 */
class KnownPhishingLookup
{
    public const MAX_AGE_HOURS = 48;

    public function __construct(private string $directory)
    {
    }

    /**
     * Normalised form of an address, used both when building the list and when
     * looking up: lowercase scheme and host, default port and #fragment removed,
     * empty path as "/". User info ("user@host") and the ?query are kept.
     */
    public static function key(string $url): ?string
    {
        $p = parse_url(trim($url));
        if ($p === false || !isset($p['scheme'], $p['host'])) {
            return null;
        }
        $scheme = strtolower($p['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            return null;
        }
        $host = strtolower(rtrim(trim($p['host'], '[]'), '.'));
        if (preg_match('/[^\x00-\x7F]/', $host) && function_exists('idn_to_ascii')) {
            $host = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $host;
        }
        if ($host === '') {
            return null;
        }
        if (str_contains($host, ':')) {
            $host = '[' . $host . ']';
        }
        $port = $p['port'] ?? null;
        if ($port !== null && !(($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443))) {
            $host .= ':' . $port;
        }
        $auth = isset($p['user']) ? $p['user'] . (isset($p['pass']) ? ':' . $p['pass'] : '') . '@' : '';
        $path = ($p['path'] ?? '') === '' ? '/' : $p['path'];
        $query = isset($p['query']) && $p['query'] !== '' ? '?' . $p['query'] : '';
        return $scheme . '://' . $auth . $host . $path . $query;
    }

    /** Shard file name for a key: first two hex digits of its SHA-256. */
    public static function shardOf(string $key): string
    {
        return substr(hash('sha256', $key), 0, 2);
    }

    /**
     * @return array{status:string, providers?:string[]}
     *   matched | no_match | stale (no download under 48 h) | unavailable | unsupported_url
     */
    public function lookup(string $url): array
    {
        $key = self::key($url);
        if ($key === null) {
            return ['status' => 'unsupported_url'];
        }
        $metaPath = $this->directory . '/metadata.json';
        if (!is_file($metaPath)) {
            return ['status' => 'unavailable'];
        }
        try {
            $meta = json_decode((string) file_get_contents($metaPath), true, 512, JSON_THROW_ON_ERROR);
            $fresh = [];
            foreach ($meta['sources'] ?? [] as $name => $source) {
                $age = time() - (int) ($source['fetched_at'] ?? 0);
                if ($age >= -300 && $age <= self::MAX_AGE_HOURS * 3600) {
                    $fresh[] = $name;
                }
            }
            if ($fresh === []) {
                return ['status' => 'stale'];
            }

            $hash = hash('sha256', $key);
            $shard = substr($hash, 0, 2);
            if (!isset($meta['shards'][$shard])) {
                return ['status' => 'no_match'];
            }
            $path = $this->directory . '/' . $shard . '.json';
            // A shard that does not match its recorded hash was only half written.
            if (!is_file($path) || hash_file('sha256', $path) !== $meta['shards'][$shard]) {
                return ['status' => 'unavailable'];
            }
            $items = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
            $match = $items[$hash] ?? null;
            if ($match === null || ($match['url'] ?? null) !== $key) {
                return ['status' => 'no_match'];
            }
            $providers = array_values(array_intersect($match['sources'] ?? [], $fresh));
            return $providers === [] ? ['status' => 'no_match'] : ['status' => 'matched', 'providers' => $providers];
        } catch (\Throwable $e) {
            error_log('KnownPhishingLookup: ' . $e->getMessage());
            return ['status' => 'unavailable'];
        }
    }
}
