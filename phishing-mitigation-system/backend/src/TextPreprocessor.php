<?php
declare(strict_types=1);

namespace App;

/**
 * TextPreprocessor (Section 3.4.2 & 3.4.3)
 * Normalizes, strips punctuation, filters structural stop words,
 * and extracts discriminative unigrams and bigrams.
 */
class TextPreprocessor
{
    public const MAX_WORDS = 200;

    // Filter purely syntactic noise while preserving informative indicators
    // (e.g. "you", "your", "not", "account", "urgent", "security")
    private const STOP_WORDS = [
        'the','is','and','a','an','of','to','in','it','on','for','as',
        'at','by','this','that','be','are','was','were','from','or',
        'been','being','into','out','up','down',
    ];

    /**
     * Lowercases, strips punctuation, removes syntactic stop words,
     * and extracts unigrams plus contextual bigrams.
     *
     * @param string $text Raw web page or email text
     * @param bool $includeBigrams Whether to include adjacent word pairs
     * @return string[] Preprocessed feature tokens
     */
    public function preprocess(string $text, bool $includeBigrams = true): array
    {
        // Only the opening words of a page are used. Phishing cues sit near the top,
        // and long pages otherwise drown them in navigation and footer text.
        $words = preg_split('/\s+/u', trim($text), self::MAX_WORDS + 1, PREG_SPLIT_NO_EMPTY);
        $text = implode(' ', array_slice($words, 0, self::MAX_WORDS));

        $text = mb_strtolower($text);
        // Retain letters, digits, and spaces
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

        // Add contextual bigrams (e.g. account_suspended, verify_immediately, privacy_policy)
        $features = $unigrams;
        $count = count($unigrams);
        for ($i = 0; $i < $count - 1; $i++) {
            $features[] = $unigrams[$i] . '_' . $unigrams[$i + 1];
        }

        return $features;
    }
}
