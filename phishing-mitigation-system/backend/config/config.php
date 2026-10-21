<?php
// Laragon defaults: root user, empty password.
return [
    'db_host' => '127.0.0.1',
    'db_name' => 'phishing_mitigation',
    'db_user' => 'root',
    'db_pass' => '',
    'model_path' => getenv('PHISHING_MODEL_PATH') ?: __DIR__ . '/../training/model/context-20261013-normalized.json',
    'lookup_directory' => getenv('PHISHING_LOOKUP_DIR') ?: __DIR__ . '/../data/known-phishing',
    'lookup_max_age_hours' => 48,
    // Wrong-result reports (page text included); reviewed with ml/src/review_feedback.py.
    'feedback_path' => getenv('PHISHING_FEEDBACK_PATH') ?: __DIR__ . '/../data/feedback/reports.jsonl',
];
