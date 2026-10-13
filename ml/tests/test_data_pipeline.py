import math
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from prepare_data import clean, url_info, group_templates
from train_model import predict, train
from prepare_feeds import lookup_key
from preprocess import preprocess


def row(url, text, label="phishing"):
    return {"url": url, "text": text, "label": label, "source": "fixture", "language": "en"}


class DataPipelineTests(unittest.TestCase):
    def test_browser_unicode_whitespace_matches_cleaned_training_boundaries(self):
        self.assertEqual(preprocess('verify\u00a0your\u00a0account\u00a0immediately'), preprocess('verify your account immediately'))

    def test_related_templates_group_across_labels_without_linking_unrelated_page(self):
        common = 'alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu '
        kept, _ = clean([row('https://one.com', common + 'first'),
                         row('https://two.com', common + 'second', 'legitimate'),
                         row('https://three.com', 'research museum painting sculpture exhibition tickets opening hours', 'legitimate')])
        self.assertGreaterEqual(group_templates(kept), 1)
        self.assertEqual(kept[0]['group_id'], kept[1]['group_id'])
        self.assertNotEqual(kept[0]['group_id'], kept[2]['group_id'])

    def test_lookup_preserves_page_routing_and_normalizes_host(self):
        self.assertEqual(lookup_key("https://EXAMPLE.com:443/Login?x=1#account"), "https://example.com/Login?x=1#account")
        self.assertNotEqual(lookup_key("https://example.com/#login"), lookup_key("https://example.com/#home"))

    def test_conflicting_identical_content_is_quarantined(self):
        kept, excluded = clean([row("https://one.com", "verify account immediately"), row("https://two.com", "Verify account immediately!", "legitimate")])
        self.assertEqual(kept, [])
        self.assertEqual([r["exclusion_reason"] for r in excluded], ["conflicting_labels"] * 2)

    def test_duplicate_copy_connects_remaining_pages_across_domains(self):
        kept, excluded = clean([row("https://a.com/1", "verify account immediately"), row("https://b.com/1", "verify account immediately"), row("https://b.com/2", "enter bank details today")])
        self.assertEqual(len(kept), 2)
        self.assertEqual(kept[0]["group_id"], kept[1]["group_id"])
        self.assertEqual(excluded[0]["exclusion_reason"], "duplicate_url_or_tokens")

    def test_public_suffix_and_shared_hosting_boundaries(self):
        self.assertEqual(url_info("https://login.bank.co.uk/a#fragment")[1], "bank.co.uk")
        self.assertNotEqual(url_info("https://alice.github.io")[1], url_info("https://bob.github.io")[1])
        self.assertEqual(url_info("https://bank.co.uk:443/a#fragment")[0], "https://bank.co.uk/a")

    def test_short_pages_retained_non_english_excluded(self):
        non_english = dict(row("https://b.com", "bonjour compte"), language="fr")
        kept, excluded = clean([row("https://a.com", "password login"), non_english])
        self.assertEqual(kept[0]["token_count"], 2)
        self.assertEqual(excluded[0]["exclusion_reason"], "non_english_or_unknown_language")

    def test_scoring_matches_hand_calculated_laplace_odds(self):
        model = train([row("https://a.com", "verify verify account"), row("https://b.com", "welcome products", "legitimate")])
        # Vocabulary 4: P(verify|phish)=3/7, P(verify|legit)=1/6.
        label, confidence, _, _ = predict(model, "verify")
        self.assertEqual(label, "phishing")
        self.assertEqual(confidence, round((3 / 7) / ((3 / 7) + (1 / 6)), 4))
        # Unseen-token handling must match current PHP, not sklearn's skip-OOV.
        label, confidence, _, _ = predict(model, "unknown")
        self.assertEqual(label, "legitimate")
        self.assertEqual(confidence, round((1 / 6) / ((1 / 7) + (1 / 6)), 4))


if __name__ == "__main__":
    unittest.main()
