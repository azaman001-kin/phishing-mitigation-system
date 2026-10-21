<?php
declare(strict_types=1);
namespace App;

class ScanService
{
    public function __construct(private KnownPhishingLookup $lookup, private string $modelPath) {}

    public function checkUrl(string $url): array
    {
        $lookup = $this->lookup->lookup($url);
        if ($lookup['status'] === 'matched') {
            return ['status' => 'phishing', 'label' => 'phishing', 'source' => 'known_url',
                'reason' => 'reported_phishing_url', 'confidence' => null, 'lookup' => $lookup];
        }
        // A lookup miss (or an unavailable feed) cannot clear a page.
        return ['status' => 'pending', 'label' => 'inconclusive', 'source' => 'known_url',
            'reason' => 'content_analysis_required', 'confidence' => null, 'lookup' => $lookup];
    }

    public function scan(string $url, string $text, ?array $context = null): array
    {
        $urlResult = $this->checkUrl($url);
        if ($urlResult['status'] === 'phishing') return $urlResult;
        $lookup = $urlResult['lookup'];
        $tokens = (new TextPreprocessor())->preprocess($text);
        $result = (new PhishingClassifier($this->modelPath))->classify($tokens, $url, $context);
        $score = $result['phishing_score'];
        if ($result['insufficient_evidence']) { $status = 'inconclusive'; $reason = 'insufficient_content'; }
        elseif ($score >= $result['warning_threshold']) { $status = 'phishing'; $reason = 'suspicious_content'; }
        elseif ($score <= $result['clear_threshold']) { $status = 'no_phishing_detected'; $reason = 'low_content_score'; }
        else { $status = 'inconclusive'; $reason = 'uncertain_content'; }
        return ['status' => $status, 'label' => $status === 'inconclusive' ? 'inconclusive' : ($status === 'phishing' ? 'phishing' : 'legitimate'),
            'source' => 'content_model', 'reason' => $reason, 'confidence' => $result['confidence'],
            'phishing_score' => $score, 'algorithm' => $result['algorithm'], 'lookup' => $lookup,
            'thresholds' => ['warning' => $result['warning_threshold'], 'clear' => $result['clear_threshold']],
            'explanation' => $result['explanation'] ?? null];
    }
}
