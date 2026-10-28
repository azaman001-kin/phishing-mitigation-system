<?php
declare(strict_types=1);

namespace App;

class PhishingClassifier
{
    public const WARNING_THRESHOLD = 0.70;

    // Calibration does not justify absolute certainty.
    private const MIN_PROBABILITY = 0.001;

    private array $model;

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

    public function logOdds(array $tokens): float
    {
        $scores = [];
        $vocab  = $this->model['vocab'] ?? [];

        // Count each feature once so repetition cannot inflate the score.
        $features = array_values(array_unique($tokens));

        foreach (['phishing', 'legitimate'] as $class) {
            $logScore   = log($this->model['priors'][$class]);
            $classTotal = $this->model['class_totals'][$class];
            $vocabSize  = $this->model['vocab_size'];

            foreach ($features as $token) {
                // Ignore unknown features rather than penalizing either class.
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

    // Map log-odds to a probability using Platt scaling fitted on held-out websites.
    public function phishingProbability(array $tokens): float
    {
        $s = $this->logOdds($tokens);
        $a = (float) ($this->model['calibration']['a'] ?? 1.0);
        $b = (float) ($this->model['calibration']['b'] ?? 0.0);
        $p = 1 / (1 + exp(-max(-700.0, min(700.0, $a * $s + $b))));
        return min(1 - self::MIN_PROBABILITY, max(self::MIN_PROBABILITY, $p));
    }

    /** @return array{label:string, confidence:float} Probability of the returned label. */
    public function classify(array $tokens): array
    {
        $p = $this->phishingProbability($tokens);
        $label = $p >= 0.5 ? 'phishing' : 'legitimate';
        return ['label' => $label, 'confidence' => round($label === 'phishing' ? $p : 1 - $p, 4)];
    }
}
