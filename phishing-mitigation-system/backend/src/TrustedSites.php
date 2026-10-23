<?php
declare(strict_types=1);

namespace App;

/**
 * Curated list of well-known websites (config/trusted_domains.txt) that are
 * never flagged. Checked before the classifier: phishing pages copy these
 * sites' text, so only the page address can separate the real site from a copy.
 */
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

    /**
     * Where a trusted page's password or card form sends its data, if that is
     * somewhere outside the trusted list. A hacked page on a trusted site
     * usually sends stolen passwords to the attacker's own server; a real login
     * page sends them to its own site or a trusted sign-in provider.
     *
     * @param string[] $formTargets Absolute form destinations from the extension
     * @return string|null The untrusted host (or e-mail domain), or null when all are trusted
     */
    public function untrustedFormTarget(array $formTargets): ?string
    {
        foreach ($formTargets as $target) {
            $scheme = strtolower((string) parse_url($target, PHP_URL_SCHEME));
            if ($scheme === 'mailto') {
                // A form that e-mails a password is never a real login.
                $address = (string) parse_url($target, PHP_URL_PATH);
                return 'e-mail to ' . (str_contains($address, '@') ? substr($address, strrpos($address, '@') + 1) : 'an address');
            }
            if (in_array($scheme, ['http', 'https'], true) && !$this->isTrusted($target)) {
                return strtolower((string) parse_url($target, PHP_URL_HOST));
            }
        }
        return null;
    }

    /** True when $host equals a listed domain or is a subdomain of one. */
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
