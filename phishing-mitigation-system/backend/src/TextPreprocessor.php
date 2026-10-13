<?php
declare(strict_types=1);

namespace App;

class TextPreprocessor
{
    private const STOP_WORDS = [
        'the','is','and','a','an','of','to','in','it','on','for','with','as',
        'at','by','this','that','be','are','was','were','from','or','but',
        'not','have','has','had','you','your','we','our','i','they','their',
        'will','would','can','could','do','does','did','if','than','then',
        'so','no','yes','all','any','been','being','into','out','up','down',
    ];

    /**
     * Lowercases, strips punctuation, removes stop words, tokenises.
     * Returns a flat array of tokens.
     */
    public function preprocess(string $text): array
    {
        $text = mb_strtolower($text);
        $text = preg_replace('/[^\p{L}\p{N}\s]/u', ' ', $text);
        // Training cleaning normalizes Unicode whitespace. Browser innerText
        // can retain NBSP, so split those boundaries at inference as well.
        $tokens = preg_split('/\s+/u', trim($text), -1, PREG_SPLIT_NO_EMPTY);

        $tokens = array_values(array_filter(
            $tokens,
            fn($t) => !in_array($t, self::STOP_WORDS, true) && mb_strlen($t) > 1
        ));

        return $tokens;
    }
}
