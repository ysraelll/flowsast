import re
from typing import Dict, List, Tuple

SEVERITY_SCORES = {'low': 0.2, 'medium': 0.5, 'high': 0.8}

NETWORK_IMPORT = re.compile(r'^\s*(?:import|from)\s+(?:socket|requests|urllib|http|httpx|aiohttp)\b', re.M)
ENCODING_IMPORT = re.compile(r'^\s*(?:import|from)\s+(?:base64|binascii|codecs|zlib)\b', re.M)


class MaliciousCodeClassifier:
    """
    Scores how risky a file is, from 0 to 1, to help decide what to review first.

    This is a set of fixed rules, not a trained model. The worst finding sets
    the base score, so one serious problem is never averaged away. Extra
    signals only raise it, and a file with no findings always scores 0.
    """

    threshold = 0.5

    def predict(self, code: str, sast_results: List[Dict]) -> Tuple[bool, float]:
        """Returns (is_suspicious, risk_score)."""
        if not sast_results:
            return False, 0.0

        score = max(SEVERITY_SCORES[f.get('severity', 'medium')] for f in sast_results)
        if score >= self.threshold:
            risks = {f.get('risk') for f in sast_results}
            score += 0.05 * min(len(risks) - 1, 2)
            # Running commands or code plus network access or encoded data is
            # typical of backdoors and downloaders.
            if risks & {'Shell command injection', 'Arbitrary code execution'}:
                score += 0.05 * bool(NETWORK_IMPORT.search(code))
                score += 0.05 * bool(ENCODING_IMPORT.search(code))

        score = round(min(score, 1.0), 2)
        return score >= self.threshold, score
