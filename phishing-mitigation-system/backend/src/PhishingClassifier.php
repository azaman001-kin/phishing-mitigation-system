<?php
declare(strict_types=1);

namespace App;
require_once __DIR__ . '/PageFeatures.php';

/**
 * Run the algorithm selected by the exported model, including legacy Naive Bayes.
 */
class PhishingClassifier
{
    private array $model;

    public function __construct(string $modelPath)
    {
        if (!file_exists($modelPath)) {
            throw new \RuntimeException(
                "Model file not found at {$modelPath}. Run training/train.php first."
            );
        }
        try {
            $this->model = json_decode(file_get_contents($modelPath), true, 512, JSON_THROW_ON_ERROR);
        } catch (\Throwable $e) {
            throw new \RuntimeException('Invalid classifier model', 0, $e);
        }
        if (isset($this->model['algorithm'])) {
            if (!in_array($this->model['algorithm'], ['tfidf_logistic', 'tfidf_complement_nb', 'tfidf_context_logistic'], true)
                || !is_array($this->model['features'] ?? null) || empty($this->model['features'])
                || !is_numeric($this->model['intercept'] ?? null)
                || !is_numeric($this->model['warning_threshold'] ?? null)
                || !is_numeric($this->model['clear_threshold'] ?? null)
                || $this->model['clear_threshold'] >= $this->model['warning_threshold']) {
                throw new \RuntimeException('Unsupported classifier model');
            }
            if ($this->model['algorithm'] === 'tfidf_context_logistic'
                && (($this->model['context_version'] ?? null) !== 1
                    || !is_array($this->model['context_weights'] ?? null)
                    || !array_is_list($this->model['context_weights'])
                    || count($this->model['context_weights']) !== 28
                    || ($this->model['context_features'] ?? null) !== PageFeatures::NAMES
                    || count(array_filter($this->model['context_weights'], 'is_numeric')) !== 28)) {
                throw new \RuntimeException('Invalid page context model');
            }
        } elseif (!isset($this->model['counts'], $this->model['priors'], $this->model['class_totals'], $this->model['vocab_size'])) {
            throw new \RuntimeException('Invalid legacy model');
        }
    }

    /**
     * @param string[] $tokens Preprocessed tokens from TextPreprocessor
     * @return array Classification, score, evidence status and decision thresholds.
     */
    public function classify(array $tokens, string $url = '', ?array $context = null): array
    {
        if (isset($this->model['algorithm'])) return $this->classifyTfidf($tokens, $url, $context);
        $scores = [];

        foreach (['phishing', 'legitimate'] as $class) {
            $logScore   = log($this->model['priors'][$class]);
            $classTotal = $this->model['class_totals'][$class];
            $vocabSize  = $this->model['vocab_size'];

            foreach ($tokens as $token) {
                $count = $this->model['counts'][$class][$token] ?? 0;
                $logScore += log(($count + 1) / ($classTotal + $vocabSize));
            }

            $scores[$class] = $logScore;
        }

        $predicted = $scores['phishing'] > $scores['legitimate'] ? 'phishing' : 'legitimate';
        $other     = $predicted === 'phishing' ? 'legitimate' : 'phishing';

        // Convert the log-score difference without exponentiating raw likelihoods.
        $confidence = 1 / (1 + exp($scores[$other] - $scores[$predicted]));

        return ['label' => $predicted, 'confidence' => round($confidence, 4),
            'phishing_score' => $predicted === 'phishing' ? $confidence : 1 - $confidence,
            'insufficient_evidence' => count($tokens) < 20,
            'warning_threshold' => 0.70, 'clear_threshold' => 0.30, 'algorithm' => 'legacy_naive_bayes'];
    }

    private function classifyTfidf(array $tokens, string $url, ?array $context): array
    {
        $counts = array_count_values($tokens);
        for ($i = 1; $i < count($tokens); $i++) {
            $bigram = $tokens[$i - 1] . ' ' . $tokens[$i];
            $counts[$bigram] = ($counts[$bigram] ?? 0) + 1;
        }
        $norm = 0.0; $weighted = 0.0; $known = 0; $wordTerms = [];
        foreach ($counts as $feature => $count) {
            if (!isset($this->model['features'][$feature])) continue;
            [$idf, $weight] = $this->model['features'][$feature];
            $value = (1 + log($count)) * $idf;
            $norm += $value * $value;
            $weighted += $value * $weight;
            $wordTerms[$feature] = $value * $weight;
            $known++;
        }
        $score = $this->model['intercept'] + ($norm > 0 ? $weighted / sqrt($norm) : 0);
        $contextMissing = false; $signalTerms = [];
        if ($this->model['algorithm'] === 'tfidf_context_logistic') {
            $contextMissing = !PageFeatures::valid($context) || !preg_match('/^https?:\/\//i', $url);
            foreach (PageFeatures::values($url, $context) as $i => $value) {
                $score += $value * $this->model['context_weights'][$i];
                $signalTerms[PageFeatures::NAMES[$i]] = $value * $this->model['context_weights'][$i];
            }
        }
        $prob = $score >= 0 ? 1 / (1 + exp(-$score)) : exp($score) / (1 + exp($score));
        return ['label' => $prob >= 0.5 ? 'phishing' : 'legitimate', 'confidence' => max($prob, 1 - $prob),
            'phishing_score' => $prob, 'known_features' => $known,
            'insufficient_evidence' => $contextMissing || $known < ($this->model['minimum_known_features'] ?? 2),
            'warning_threshold' => $this->model['warning_threshold'], 'clear_threshold' => $this->model['clear_threshold'],
            'algorithm' => $this->model['algorithm'],
            'explanation' => $this->explain($wordTerms, $norm, $signalTerms, $context)];
    }

    /**
     * Exact log-odds contributions: baseline + words + signals equals the logit of the score.
     * The constant "structure available" term belongs to the baseline, not to the page.
     */
    private function explain(array $wordTerms, float $norm, array $signalTerms, ?array $context): array
    {
        $length = $norm > 0 ? sqrt($norm) : 1.0;
        $baseline = (float) $this->model['intercept'] + ($signalTerms['context_available'] ?? 0.0);
        unset($signalTerms['context_available']);
        $items = [];
        foreach ($wordTerms as $feature => $term) {
            $items[] = ['kind' => 'word', 'name' => (string) $feature, 'label' => "“{$feature}”", 'contribution' => $term / $length];
        }
        foreach ($signalTerms as $name => $term) {
            if ($term != 0.0) $items[] = ['kind' => 'signal', 'name' => $name, 'label' => PageFeatures::label($name, $context), 'contribution' => $term];
        }
        $up = array_values(array_filter($items, fn($i) => $i['contribution'] > 0));
        $down = array_values(array_filter($items, fn($i) => $i['contribution'] < 0));
        usort($up, fn($a, $b) => $b['contribution'] <=> $a['contribution']);
        usort($down, fn($a, $b) => $a['contribution'] <=> $b['contribution']);
        return ['baseline' => $baseline, 'known_words' => count($wordTerms),
            'words' => array_sum(array_map(fn($t) => $t / $length, $wordTerms)),
            'signals' => array_sum($signalTerms),
            'towards_phishing' => array_slice($up, 0, 6), 'towards_legitimate' => array_slice($down, 0, 6)];
    }
}
