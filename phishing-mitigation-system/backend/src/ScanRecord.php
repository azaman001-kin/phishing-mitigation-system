<?php
declare(strict_types=1);

namespace App;

use PDO;
use PDOException;

/**
 * Class ScanRecord
 *
 * Represents a single entity row in the MySQL scan_log table.
 * Adheres strictly to Figure 3.2 (Class Diagram) and Section 3.4.2 of Chapter 3.
 * Attributes: id (int), url (string), classification (string), confidence (float),
 *             textLength (int), scannedAt (datetime/string).
 * Method: save() persists the record to the database using a prepared PDO statement.
 */
class ScanRecord
{
    public ?int $id;
    public string $url;
    public string $classification;
    public float $confidence;
    public int $textLength;
    public ?string $scannedAt;
    private PDO $dbConnection;

    public function __construct(
        PDO $dbConnection,
        string $url,
        string $classification,
        float $confidence,
        int $textLength,
        ?int $id = null,
        ?string $scannedAt = null
    ) {
        $this->dbConnection  = $dbConnection;
        $this->url           = $url;
        $this->classification = $classification;
        $this->confidence    = $confidence;
        $this->textLength    = $textLength;
        $this->id            = $id;
        $this->scannedAt     = $scannedAt;
    }

    /**
     * Persists the record to the scan_log table using a prepared PDO statement.
     */
    public function save(): bool
    {
        try {
            $stmt = $this->dbConnection->prepare(
                'INSERT INTO scan_log (url, classification, confidence, text_length)
                 VALUES (:url, :classification, :confidence, :text_length)'
            );

            $result = $stmt->execute([
                ':url'            => $this->url,
                ':classification' => $this->classification,
                ':confidence'     => $this->confidence,
                ':text_length'    => $this->textLength,
            ]);

            if ($result) {
                $this->id = (int) $this->dbConnection->lastInsertId();
            }

            return $result;
        } catch (PDOException $e) {
            error_log('ScanRecord save error: ' . $e->getMessage());
            return false;
        }
    }
}
