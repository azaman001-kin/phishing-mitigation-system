<?php
declare(strict_types=1);
namespace App;

/**
 * Append-only log of user "wrong result" reports, one JSON object per line.
 * Reports are claims for later review, never training labels on their own.
 */
class FeedbackLog
{
    public function __construct(private string $path) {}

    public function append(array $report): string
    {
        $directory = dirname($this->path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Feedback directory unavailable');
        }
        $id = bin2hex(random_bytes(8));
        $line = json_encode(['id' => $id, 'received_at' => gmdate('c')] + $report,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n";
        $handle = fopen($this->path, 'ab');
        if ($handle === false) throw new \RuntimeException('Feedback log unavailable');
        try {
            if (!flock($handle, LOCK_EX) || fwrite($handle, $line) !== strlen($line)) {
                throw new \RuntimeException('Feedback log write failed');
            }
            fflush($handle);
            flock($handle, LOCK_UN);
        } finally {
            fclose($handle);
        }
        return $id;
    }
}
