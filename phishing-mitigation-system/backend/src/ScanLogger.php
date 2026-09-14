<?php
declare(strict_types=1);

namespace App;

use PDO;
use PDOException;

class ScanLogger
{
    private PDO $db;

    public function __construct()
    {
        $c = require __DIR__ . '/../config/config.php';
        $this->db = new PDO(
            "mysql:host={$c['db_host']};dbname={$c['db_name']};charset=utf8mb4",
            $c['db_user'],
            $c['db_pass'],
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
        );
    }

    public function logResult(string $url, string $classification, float $confidence, int $textLength): void
    {
        try {
            $stmt = $this->db->prepare(
                'INSERT INTO scan_log (url, classification, confidence, text_length)
                 VALUES (:url, :classification, :confidence, :text_length)'
            );
            $stmt->execute([
                ':url'            => $url,
                ':classification' => $classification,
                ':confidence'     => $confidence,
                ':text_length'    => $textLength,
            ]);
        } catch (PDOException $e) {
            // Logging must never break the user-facing classification response.
            error_log('ScanLogger failed: ' . $e->getMessage());
        }
    }
}
