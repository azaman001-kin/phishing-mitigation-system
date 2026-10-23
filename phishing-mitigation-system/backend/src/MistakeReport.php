<?php
declare(strict_types=1);

namespace App;

use PDO;

/**
 * Class MistakeReport
 *
 * One row of the mistake_report table: a user said a page flagged as phishing
 * is actually safe. Stored with the model's verdict and the page text so the
 * team can review it and, if it is a genuine mistake, add the page to the
 * legitimate training corpus. Reports never change the model automatically.
 */
class MistakeReport
{
    public ?int $id = null;

    public function __construct(
        private PDO $dbConnection,
        public string $url,
        public string $modelLabel,
        public float $modelConfidence,
        public string $pageText
    ) {
    }

    /** Persists the report with a prepared PDO statement; throws PDOException on failure. */
    public function save(): bool
    {
        $stmt = $this->dbConnection->prepare(
            'INSERT INTO mistake_report (url, model_label, model_confidence, page_text)
             VALUES (:url, :model_label, :model_confidence, :page_text)'
        );
        $result = $stmt->execute([
            ':url'              => $this->url,
            ':model_label'      => $this->modelLabel,
            ':model_confidence' => $this->modelConfidence,
            ':page_text'        => $this->pageText,
        ]);
        if ($result) {
            $this->id = (int) $this->dbConnection->lastInsertId();
        }
        return $result;
    }
}
