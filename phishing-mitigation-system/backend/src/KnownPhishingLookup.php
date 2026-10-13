<?php
declare(strict_types=1);
namespace App;

class KnownPhishingLookup
{
    public function __construct(private string $directory, private int $maxAgeHours = 48) {}

    public static function key(string $url): ?string
    {
        $p = parse_url($url);
        if ($p === false || !isset($p['scheme'], $p['host']) || !in_array(strtolower($p['scheme']), ['http', 'https'], true)) return null;
        $scheme = strtolower($p['scheme']);
        $host = strtolower(rtrim(trim($p['host'], '[]'), '.'));
        if (preg_match('/[^\x00-\x7F]/', $host)) {
            if (!function_exists('idn_to_ascii')) return null;
            $host = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if ($host === false) return null;
        }
        if (str_contains($host, ':')) $host = '[' . $host . ']';
        $auth = isset($p['user']) ? $p['user'] . (isset($p['pass']) ? ':' . $p['pass'] : '') . '@' : '';
        $port = $p['port'] ?? null;
        if ($port !== null && !(($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443))) $host .= ':' . $port;
        return $scheme . '://' . $auth . $host . (($p['path'] ?? '') ?: '/')
            . (isset($p['query']) && $p['query'] !== '' ? '?' . $p['query'] : '')
            . (isset($p['fragment']) && $p['fragment'] !== '' ? '#' . $p['fragment'] : '');
    }

    public function lookup(string $url): array
    {
        $key = self::key($url);
        if ($key === null) return ['status' => 'unsupported_url'];
        if (!is_file($this->directory . '/metadata.json')) return ['status' => 'unavailable'];
        try {
            $meta = json_decode(file_get_contents($this->directory . '/metadata.json'), true, 512, JSON_THROW_ON_ERROR);
            $stamp = strtotime($meta['snapshot_at'] ?? '');
            if ($stamp === false || time() - $stamp > $this->maxAgeHours * 3600 || $stamp > time() + 300) return ['status' => 'stale'];
            $hash = hash('sha256', $key);
            $shard = substr($hash, 0, 2);
            if (!isset($meta['shards'][$shard])) return ['status' => 'unavailable'];
            $path = $this->directory . '/' . $shard . '.json';
            if (!is_file($path) || hash_file('sha256', $path) !== $meta['shards'][$shard]) return ['status' => 'unavailable'];
            $items = json_decode(file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
            $match = $items[$hash] ?? null;
            if ($match === null) return ['status' => 'no_match', 'snapshot_at' => $meta['snapshot_at']];
            if (($match['url_key'] ?? null) !== $key) return ['status' => 'unavailable'];
            return ['status' => 'matched', 'providers' => $match['sources'], 'snapshot_at' => $meta['snapshot_at']];
        } catch (\Throwable $e) {
            error_log('KnownPhishingLookup: ' . $e->getMessage());
            return ['status' => 'unavailable'];
        }
    }
}
