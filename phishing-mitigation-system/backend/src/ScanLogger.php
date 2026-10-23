<?php
declare(strict_types=1);

namespace App;

use PDO;
use PDOException;

require_once __DIR__ . '/ScanRecord.php';

/**
 * Class ScanLogger
 *
 * Responsible for managing the database connection and orchestrating the
 * persistence of scan results via ScanRecord entities.
 * Adheres strictly to Figure 3.2 and Figure 3.3.
 */
class ScanLogger
{
    private PDO $dbConnection;

    public function __construct(?PDO $dbConnection = null)
    {
        if ($dbConnection !== null) {
            $this->dbConnection = $dbConnection;
            return;
        }

        $c = require __DIR__ . '/../config/config.php';
        $this->dbConnection = new PDO(
            "mysql:host={$c['db_host']};dbname={$c['db_name']};charset=utf8mb4",
            $c['db_user'],
            $c['db_pass'],
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]
        );
    }

    public function logResult(string $url, string $classification, float $confidence, int $textLength): bool
    {
        try {
            $record = new ScanRecord(
                $this->dbConnection,
                $url,
                $classification,
                $confidence,
                $textLength
            );
            return $record->save();
        } catch (PDOException $e) {
            // Logging must never break the user-facing classification response.
            error_log('ScanLogger failed: ' . $e->getMessage());
            return false;
        }
    }

    public function getDbConnection(): PDO
    {
        return $this->dbConnection;
    }
}

