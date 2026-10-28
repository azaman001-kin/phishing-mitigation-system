<?php
declare(strict_types=1);

namespace App;

class TrustedSites
{
    /** @var string[] */
    private array $trusted = [];
    /** @var string[] */
    private array $excluded = [];

    public function __construct(string $listPath)
    {
        $lines = is_file($listPath) ? file($listPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
        foreach ($lines as $line) {
            $line = strtolower(trim($line));
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if ($line[0] === '!') {
                $this->excluded[] = substr($line, 1);
            } else {
                $this->trusted[] = $line;
            }
        }
    }

    public function isTrusted(string $url): bool
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        $host = strtolower(rtrim((string) parse_url($url, PHP_URL_HOST), '.'));
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            return false;
        }
        return self::under($host, $this->trusted) && !self::under($host, $this->excluded);
    }

    /** @param string[] $formTargets */
    public function untrustedFormTarget(array $formTargets): ?string
    {
        foreach ($formTargets as $target) {
            $scheme = strtolower((string) parse_url($target, PHP_URL_SCHEME));
            if ($scheme === 'mailto') {
                $address = (string) parse_url($target, PHP_URL_PATH);
                return 'e-mail to ' . (str_contains($address, '@') ? substr($address, strrpos($address, '@') + 1) : 'an address');
            }
            if (in_array($scheme, ['http', 'https'], true) && !$this->isTrusted($target)) {
                return strtolower((string) parse_url($target, PHP_URL_HOST));
            }
        }
        return null;
    }

    private static function under(string $host, array $domains): bool
    {
        foreach ($domains as $domain) {
            if ($host === $domain || str_ends_with($host, '.' . $domain)) {
                return true;
            }
        }
        return false;
    }
}
