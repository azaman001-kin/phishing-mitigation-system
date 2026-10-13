<?php
declare(strict_types=1);
require __DIR__ . '/../../phishing-mitigation-system/backend/src/TextPreprocessor.php';
require __DIR__ . '/../../phishing-mitigation-system/backend/src/PhishingClassifier.php';
$model = new \App\PhishingClassifier($argv[1]);
$pre = new \App\TextPreprocessor();
$texts = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
echo json_encode(array_map(function ($text) use ($pre, $model) {
    $row = is_array($text) ? $text : ['text' => $text];
    $tokens = $pre->preprocess($row['text']);
    return ['tokens' => $tokens, 'prediction' => $model->classify($tokens, $row['url'] ?? '', $row['page_context'] ?? null)];
}, $texts), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
