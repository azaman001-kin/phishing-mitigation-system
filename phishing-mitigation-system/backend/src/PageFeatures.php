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

    private const PHRASES = ['url_length' => 'length of the web address', 'host_length' => 'length of the domain name',
        'path_length' => 'length of the page path', 'query_length' => 'query string in the address',
        'host_dots' => 'dots in the domain name', 'host_hyphens' => 'hyphens in the domain name',
        'host_digit_fraction' => 'digits in the domain name', 'url_percent' => 'encoded (%) characters in the address',
        'path_depth' => 'page sits in sub-folders', 'https' => 'uses HTTPS', 'ip_host' => 'address is a bare IP number',
        'userinfo' => 'username hidden in the address', 'punycode' => 'look-alike (punycode) domain',
        'url_keywords' => 'login/verify words in the address', 'external_form_ratio' => 'forms send data to another site',
        'external_link_ratio' => 'links go to other sites', 'context_available' => 'page structure available'];
    /** Count phrases: [singular, plural]; a leading "has" reads naturally after "Looks genuine:". */
    private const COUNT_PHRASES = ['forms' => ['has 1 form', 'has %d forms'], 'passwords' => ['has 1 password field', 'has %d password fields'],
        'inputs' => ['has 1 input field', 'has %d input fields'], 'hidden_inputs' => ['has 1 hidden field', 'has %d hidden fields'],
        'links' => ['has 1 link', 'has %d links'], 'iframes' => ['has 1 embedded frame', 'has %d embedded frames'],
        'scripts' => ['has 1 script', 'has %d scripts'], 'external_forms' => ['1 form sends data to another site', '%d forms send data to another site'],
        'insecure_forms' => ['1 form sends data over plain HTTP', '%d forms send data over plain HTTP'],
        'empty_forms' => ['1 form has no destination', '%d forms have no destination'],
        'external_links' => ['1 link goes to another site', '%d links go to other sites']];

    /** Plain-language phrase for a feature, using the page's real counts where they exist. */
    public static function label(string $name, ?array $context): string
    {
        $c = self::valid($context) ? $context : null;
        if (isset(self::COUNT_PHRASES[$name])) {
            if ($c === null) return str_replace(['has %d ', '%d '], '', self::COUNT_PHRASES[$name][1]);
            $n = (int) $c[$name];
            return $n === 1 ? self::COUNT_PHRASES[$name][0] : sprintf(self::COUNT_PHRASES[$name][1], $n);
        }
        if ($c !== null && $name === 'external_link_ratio' && $c['links'] > 0) {
            return round(100 * $c['external_links'] / $c['links']) . '% of links go to other sites';
        }
        if ($c !== null && $name === 'external_form_ratio' && $c['forms'] > 0) {
            return round(100 * $c['external_forms'] / $c['forms']) . '% of forms send data to another site';
        }
        return self::PHRASES[$name] ?? $name;
    }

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
