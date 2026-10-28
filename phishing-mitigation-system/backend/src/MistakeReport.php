<?php
declare(strict_types=1);

namespace App;

use PDO;

// Reports are stored for review; they do not update the model.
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
