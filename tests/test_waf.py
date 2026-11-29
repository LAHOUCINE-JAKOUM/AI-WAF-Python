import unittest

from waf import (
    MAX_PAYLOAD_LENGTH,
    WEIGHTS,
    analyze,
    classify,
    extract_features,
    score,
)


class WafScorerTests(unittest.TestCase):
    def test_normal_request_has_no_rule_matches(self):
        result = analyze(
            {
                "method": "POST",
                "url": "/api/login",
                "body": "user=alice&pass=Pass123",
                "headers": {"User-Agent": "Mozilla/5.0"},
            }
        )
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["band"], "LOW_SCORE")
        self.assertTrue(result["timestamp"].endswith("Z"))

    def test_example_attack_scores_match_documented_bands(self):
        sqli = analyze({"url": "UNION SELECT username", "body": ""})
        combined = analyze(
            {"url": "UNION SELECT", "body": "<script>alert(1)</script>"}
        )
        self.assertEqual(sqli["score"], 40)
        self.assertEqual(sqli["band"], "ELEVATED_SCORE_REVIEW")
        self.assertEqual(combined["score"], 75)
        self.assertEqual(combined["band"], "HIGH_SCORE_REVIEW")

    def test_score_boundaries_are_inclusive(self):
        self.assertEqual(classify(34)[0], "LOW_SCORE")
        self.assertEqual(classify(35)[0], "ELEVATED_SCORE_REVIEW")
        self.assertEqual(classify(69)[0], "ELEVATED_SCORE_REVIEW")
        self.assertEqual(classify(70)[0], "HIGH_SCORE_REVIEW")

    def test_entropy_threshold_adds_weight(self):
        features = {name: 0 for name in WEIGHTS}
        features["entropy"] = 5.499
        self.assertEqual(score(features), (0, []))
        features["entropy"] = 5.5
        self.assertEqual(score(features), (15, ["high entropy (+15)"]))

    def test_malformed_request_values_are_rejected(self):
        for request in (None, [], {"url": 3}, {"body": None}, {"headers": []}):
            with self.subTest(request=request):
                with self.assertRaises((TypeError, ValueError)):
                    extract_features(request)

    def test_non_string_user_agent_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "User-Agent"):
            extract_features({"headers": {"User-Agent": 123}})

    def test_oversized_payload_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "10000 characters"):
            extract_features({"url": "x" * MAX_PAYLOAD_LENGTH})

    def test_invalid_entropy_and_score_values_are_rejected(self):
        features = {name: 0 for name in WEIGHTS}
        features["entropy"] = float("nan")
        with self.assertRaisesRegex(ValueError, "finite"):
            score(features)
        for value in (-1, 1.5, True):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "non-negative integer"):
                    classify(value)


if __name__ == "__main__":
    unittest.main()
