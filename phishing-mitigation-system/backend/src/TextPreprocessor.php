<?php
declare(strict_types=1);

namespace App;

class TextPreprocessor
{
    public const MAX_WORDS = 200;

    private const STOP_WORDS = [
        'the','is','and','a','an','of','to','in','it','on','for','as',
        'at','by','this','that','be','are','was','were','from','or',
        'been','being','into','out','up','down',
    ];

    /** @return string[] */
    public function preprocess(string $text, bool $includeBigrams = true): array
    {
        // Limit input so navigation and footer text do not dominate the features.
        $words = preg_split('/\s+/u', trim($text), self::MAX_WORDS + 1, PREG_SPLIT_NO_EMPTY);
        $text = implode(' ', array_slice($words, 0, self::MAX_WORDS));

        $text = mb_strtolower($text);
        $text = preg_replace('/[^\p{L}\p{N}\s]/u', ' ', $text);
        $raw = preg_split('/\s+/', trim($text), -1, PREG_SPLIT_NO_EMPTY);

        $unigrams = [];
        foreach ($raw as $t) {
            if (!in_array($t, self::STOP_WORDS, true) && mb_strlen($t) > 1) {
                $unigrams[] = $t;
            }
        }

        if (!$includeBigrams || count($unigrams) < 2) {
            return $unigrams;
        }

        $features = $unigrams;
        $count = count($unigrams);
        for ($i = 0; $i < $count - 1; $i++) {
            $features[] = $unigrams[$i] . '_' . $unigrams[$i + 1];
        }

        return $features;
    }
}
