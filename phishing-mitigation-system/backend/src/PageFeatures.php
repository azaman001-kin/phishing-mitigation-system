<?php
declare(strict_types=1);
namespace App;

/** Version 1 matches ml/src/page_features.py. Only counts; no entered values. */
class PageFeatures
{
    public const COUNTS = ['forms','passwords','inputs','hidden_inputs','links','iframes','scripts',
        'external_forms','insecure_forms','empty_forms','external_links'];
    public const NAMES = ['url_length','host_length','path_length','query_length','host_dots','host_hyphens',
        'host_digit_fraction','url_percent','path_depth','https','ip_host','userinfo','punycode','url_keywords',
        ...self::COUNTS,'external_form_ratio','external_link_ratio','context_available'];

    public static function valid(?array $context): bool
    {
        if (($context['version'] ?? null) !== 1) return false;
        foreach (self::COUNTS as $key) {
            $v = $context[$key] ?? null;
            if ((!is_int($v) && !is_float($v)) || !is_finite((float)$v) || $v < 0 || $v > 10000) return false;
        }
        return $context['external_forms'] <= $context['forms'] && $context['insecure_forms'] <= $context['forms']
            && $context['empty_forms'] <= $context['forms'] && $context['external_links'] <= $context['links']
            && $context['passwords'] + $context['hidden_inputs'] <= $context['inputs'];
    }

    public static function values(string $url, ?array $context): array
    {
        $url = trim($url);
        if (!str_contains($url, '://')) $url = 'https://' . $url;
        $p = parse_url($url) ?: [];
        $host = rtrim(mb_strtolower(trim($p['host'] ?? '', '[]'), 'UTF-8'), '.');
        $path = $p['path'] ?? ''; $query = $p['query'] ?? '';
        $available = self::valid($context);
        $c = $available ? $context : array_fill_keys(self::COUNTS, 0);
        preg_match_all('/[0-9]/', $host, $digits);
        preg_match_all('/login|signin|verify|secure|account|password|update|auth|wallet/', strtolower($url), $keywords);
        $result = [min(strlen($url),2000)/200, min(strlen($host),300)/100, min(strlen($path),2000)/200,
            min(strlen($query),2000)/200, min(substr_count($host,'.'),20)/10, min(substr_count($host,'-'),20)/10,
            count($digits[0])/max(strlen($host),1), min(substr_count($url,'%'),20)/10,
            min(count(array_filter(explode('/', $path), fn($s) => $s !== '')),20)/10,
            (float)(strtolower($p['scheme'] ?? '') === 'https'),
            (float)(preg_match('/^[0-9.]+$/D', $host) === 1 || str_contains($host, ':')),
            (float)(isset($p['user']) || isset($p['pass'])), (float)str_contains($host,'xn--'), min(count($keywords[0]),10)/5];
        foreach (self::COUNTS as $key) $result[] = log(1 + min($c[$key],1000))/log(1001);
        $result[] = $c['external_forms']/max($c['forms'],1);
        $result[] = $c['external_links']/max($c['links'],1);
        $result[] = (float)$available;
        return $result;
    }
}
