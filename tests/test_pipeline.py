import unittest
import os
import joblib
from src.feature_extraction import EmailFeatureExtractor, extract_threat_indicators
from src.dataset_generator import generate_phishing_dataset
from src.model_trainer import train_and_evaluate_model

class TestPhishingDetector(unittest.TestCase):

    def setUp(self):
        self.data_path = os.path.join("data", "test_phishing_emails.csv")
        self.model_dir = os.path.join("models", "test_models")

    def test_feature_extractor(self):
        extractor = EmailFeatureExtractor()
        sample_email = "URGENT: Verify your account at http://192.168.1.50/login.php! Click now!"
        features = extractor.transform([sample_email])
        
        self.assertEqual(features.shape[0], 1)
        self.assertEqual(features.shape[1], 11)
        
        # Check that IP URL feature and Urgent count are detected
        # index 1 = has_ip_url, index 7 = urgent_word_count
        self.assertEqual(features[0][1], 1) # has_ip_url
        self.assertGreater(features[0][7], 0) # urgent_word_count

    def test_threat_indicators(self):
        sample = "Password reset notice: http://sec-bank-update.xyz/login.php"
        threat_info = extract_threat_indicators(sample)
        
        self.assertEqual(len(threat_info["urls"]), 1)
        self.assertGreater(len(threat_info["threat_indicators"]), 0)

    def test_model_training_and_inference(self):
        # Generate small dataset
        generate_phishing_dataset(output_path=self.data_path, num_samples=100)
        
        # Train model
        pipeline, metrics = train_and_evaluate_model(data_path=self.data_path, model_dir=self.model_dir)
        
        self.assertGreaterEqual(metrics["accuracy"], 0.90)
        self.assertIn("confusion_matrix", metrics)

        # Test inference
        phish_test = "URGENT: Account locked! Verify password at http://192.168.1.1/login"
        safe_test = "Hi team, attached is the sprint review agenda for our meeting: https://docs.google.com/document/d/123"

        phish_pred = pipeline.predict([phish_test])[0]
        safe_pred = pipeline.predict([safe_test])[0]

        self.assertEqual(phish_pred, 1) # Phishing
        self.assertEqual(safe_pred, 0)  # Safe

    def tearDown(self):
        if os.path.exists(self.data_path):
            os.remove(self.data_path)

if __name__ == "__main__":
    unittest.main()
