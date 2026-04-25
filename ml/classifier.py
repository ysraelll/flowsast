import numpy as np
from typing import List, Dict, Tuple

class MaliciousCodeClassifier:
    """
    A simplified ML classifier for detecting malicious Python code.
    In a real-world scenario, this would use a trained model (e.g., Random Forest or a Transformer).
    For this initial implementation, we use a feature-based heuristic model.
    """

    def __init__(self):
        # Weights for specific features (heuristics)
        # Higher value = higher likelihood of being malicious
        self.feature_weights = {
            'shell_execution': 0.8,
            'unsafe_deserialization': 0.9,
            'network_socket': 0.7,
            'obfuscation_detected': 0.6,
            'file_system_manipulation': 0.4
        }
        self.threshold = 0.5

    def extract_features(self, code: str, sast_results: List[Dict]) -> Dict[str, float]:
        """
        Extracts numerical features from the code and SAST results.
        """
        features = {k: 0.0 for k in self.feature_weights}

        # Features from SAST results
        for finding in sast_results:
            risk = finding.get('risk', '').lower()
            if 'shell' in risk:
                features['shell_execution'] = 1.0
            elif 'deserialization' in risk:
                features['unsafe_deserialization'] = 1.0

        # Features from raw code analysis (heuristic)
        if 'socket' in code or 'requests' in code:
            features['network_socket'] = 1.0

        # Simple obfuscation detection: high density of base64 or eval/exec in loops
        if 'base64' in code and ('eval' in code or 'exec' in code):
            features['obfuscation_detected'] = 1.0

        if 'os.remove' in code or 'os.rmdir' in code:
            features['file_system_manipulation'] = 1.0

        return features

    def predict(self, code: str, sast_results: List[Dict]) -> Tuple[bool, float]:
        """
        Predicts if the code is malicious based on features.
        Returns (is_malicious, confidence_score).
        """
        features = self.extract_features(code, sast_results)

        # Weighted average of features
        weighted_sum = sum(features[f] * self.feature_weights[f] for f in features)
        total_weight = sum(self.feature_weights.values())

        confidence = weighted_sum / total_weight if total_weight > 0 else 0
        is_malicious = confidence >= (self.threshold / 2) # Lower threshold for safety

        return is_malicious, confidence

if __name__ == "__main__":
    classifier = MaliciousCodeClassifier()

    # Test case: Malicious
    mal_code = "import os; os.system('rm -rf /'); import socket; s=socket.socket()"
    mal_sast = [{'risk': 'Shell command injection'}]
    print(f"Malicious test: {classifier.predict(mal_code, mal_sast)}")

    # Test case: Benign
    ben_code = "print('Hello World'); x = 1 + 1"
    ben_sast = []
    print(f"Benign test: {classifier.predict(ben_code, ben_sast)}")
