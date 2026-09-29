CREATE DATABASE IF NOT EXISTS phishing_mitigation;
USE phishing_mitigation;

CREATE TABLE IF NOT EXISTS scan_log (
    id INT(11) NOT NULL AUTO_INCREMENT,
    url TEXT NOT NULL,
    classification ENUM('phishing','legitimate','inconclusive') NOT NULL,
    confidence FLOAT(5,4) NOT NULL,
    text_length INT(11) NOT NULL,
    scanned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    INDEX idx_url (url(255)),
    INDEX idx_classification_scanned (classification, scanned_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
