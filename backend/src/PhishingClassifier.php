<?php
declare(strict_types=1);

namespace App;

/**
 * Multinomial Naive Bayes with Laplace (add-one) smoothing, implemented
 * directly per the formulas in Chapter 3.4.6 rather than relying on a
 * third-party library's black-box predict(), so the confidence score
 * the whole system depends on is fully transparent and defensible.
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
        $this->model = json_decode(file_get_contents($modelPath), true);
    }

    /**
     * @param string[] $tokens Preprocessed tokens from TextPreprocessor
     * @return array{label:string, confidence:float}
     */
    public function classify(array $tokens): array
    {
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

        // Normalise the log-odds gap into a 0-1 confidence without
        // exponentiating the raw (very negative) log scores directly.
        $confidence = 1 / (1 + exp($scores[$other] - $scores[$predicted]));

        return ['label' => $predicted, 'confidence' => round($confidence, 4)];
    }
}
