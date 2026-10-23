<?php
declare(strict_types=1);

namespace App;

/**
 * Multinomial Naive Bayes with Laplace (add-one) smoothing, implemented
 * directly per the formulas in Chapter 3.4.6.
 *
 * Implements transparent, defensible Bayesian posterior calculation
 * over unigram and bigram feature tokens.
 */
class PhishingClassifier
{
    /**
     * A page is flagged when its calibrated probability of being phishing
     * reaches this value (Chapter 3: 0.70). Benchmark: 60.4% of phishing caught,
     * 0.9% of legitimate pages warned, 96.8% precision (training/benchmark.php).
     */
    public const WARNING_THRESHOLD = 0.70;

    /**
     * Probabilities are kept inside [0.001, 0.999]: calibration is fitted on a
     * few thousand held-out pages, which cannot support anything more certain.
     */
    private const MIN_PROBABILITY = 0.001;

    private array $model;

    /** @param string|array $model Path to model.json, or the decoded model itself */
    public function __construct(string|array $model)
    {
        if (is_array($model)) {
            $this->model = $model;
            return;
        }
        if (!file_exists($model)) {
            throw new \RuntimeException(
                "Model file not found at {$model}. Run training/train.php first."
            );
        }
        $this->model = json_decode(file_get_contents($model), true);
    }

    /**
     * Naive Bayes log-odds: log P(phishing | page) - log P(legitimate | page),
     * from Laplace-smoothed class likelihoods (Section 3.4.6).
     *
     * @param string[] $tokens Preprocessed tokens from TextPreprocessor
     */
    public function logOdds(array $tokens): float
    {
        $scores = [];
        $vocab  = $this->model['vocab'] ?? [];

        // Evaluate unique feature presence per document (Binarized Multinomial Naive Bayes)
        // to prevent long-page repetition from distorting Bayesian log-odds.
        $features = array_values(array_unique($tokens));

        foreach (['phishing', 'legitimate'] as $class) {
            $logScore   = log($this->model['priors'][$class]);
            $classTotal = $this->model['class_totals'][$class];
            $vocabSize  = $this->model['vocab_size'];

            foreach ($features as $token) {
                // Out-of-vocabulary tokens carry no class-specific evidence;
                // skipping them prevents arbitrary noise penalties.
                if (!empty($vocab) && !isset($vocab[$token])) {
                    continue;
                }

                $count = $this->model['counts'][$class][$token] ?? 0;
                $logScore += log(($count + 1) / ($classTotal + $vocabSize));
            }

            $scores[$class] = $logScore;
        }

        return $scores['phishing'] - $scores['legitimate'];
    }

    /**
     * Probability that the page is phishing. Raw Naive Bayes posteriors are
     * almost always 0% or 100% because the independence assumption multiplies
     * hundreds of correlated word likelihoods. Platt scaling (fitted by
     * train.php on held-out websites) maps the log-odds to a probability that
     * matches how often the model is actually right: P = 1 / (1 + e^-(a*s + b)).
     */
    public function phishingProbability(array $tokens): float
    {
        $s = $this->logOdds($tokens);
        $a = (float) ($this->model['calibration']['a'] ?? 1.0);
        $b = (float) ($this->model['calibration']['b'] ?? 0.0);
        $p = 1 / (1 + exp(-max(-700.0, min(700.0, $a * $s + $b))));
        return min(1 - self::MIN_PROBABILITY, max(self::MIN_PROBABILITY, $p));
    }

    /**
     * Classifies a set of preprocessed tokens using Laplace-smoothed Multinomial Naive Bayes.
     *
     * @param string[] $tokens Preprocessed tokens from TextPreprocessor
     * @return array{label:string, confidence:float} confidence = calibrated probability of the label
     */
    public function classify(array $tokens): array
    {
        $p = $this->phishingProbability($tokens);
        $label = $p >= 0.5 ? 'phishing' : 'legitimate';
        return ['label' => $label, 'confidence' => round($label === 'phishing' ? $p : 1 - $p, 4)];
    }
}
