
import re
from pathlib import Path
import joblib

MODEL_PATH = Path(__file__).parent / "models" / "phone_call_scam_model.joblib"


def preprocess_text(text):
    """Apply the same preprocessing used during model training."""
    text = str(text).lower()
    text = re.sub(r'http\S+|www\.\S+', ' URL ', text)
    text = re.sub(r'[^a-z0-9\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text


class CallScamDetector:
    """Loads the saved TF-IDF vectorizer and LinearSVC."""

    def __init__(self, model_path=MODEL_PATH):
        self.model_path = Path(model_path)
        self.bundle = None
        self.vectorizer = None
        self.model = None
        self.labels = {0: "Non-Scam", 1: "Scam"}

    def load(self):
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Model not found: {self.model_path}"
            )

        self.bundle = joblib.load(self.model_path)

        if not isinstance(self.bundle, dict):
            raise TypeError("Expected a dictionary model bundle.")

        self.vectorizer = self.bundle.get("vectorizer")
        self.model = self.bundle.get("model")
        self.labels = self.bundle.get("labels", self.labels)

        if self.vectorizer is None or self.model is None:
            raise ValueError(
                "Model bundle must contain vectorizer and model."
            )

        return self

    def predict(self, transcript: str):
        if self.model is None or self.vectorizer is None:
            self.load()

        if not transcript or not transcript.strip():
            raise ValueError("Please enter a call transcript.")

        text = preprocess_text(transcript)

        features = self.vectorizer.transform([text])

        prediction = int(self.model.predict(features)[0])
        decision = float(self.model.decision_function(features)[0])

        label = self.labels.get(
            prediction,
            "Scam" if prediction == 1 else "Non-Scam"
        )

        return {
            "prediction": prediction,
            "label": label,
            "decision_score": decision,
            "feature_count": int(features.shape[1]),
        }


def find_indicators(transcript: str):
    """Explainability hints; do not change ML prediction."""
    text = transcript.lower()

    patterns = {
        "Urgency or pressure": [
            "immediately", "urgent", "right now",
            "within 24 hours", "final warning",
            "act now", "your account will be blocked",
        ],
        "Requests for sensitive information": [
            "password", "otp", "one-time password",
            "pin", "cvv", "verification code", "bank details",
        ],
        "Payment or transfer pressure": [
            "transfer money", "send money", "wire transfer",
            "payment", "gift card", "crypto", "cryptocurrency",
        ],
        "Threats or intimidation": [
            "arrest", "police", "legal action",
            "warrant", "suspend your account",
            "account will be closed",
        ],
        "Impersonation cues": [
            "bank officer", "government department",
            "tax department", "technical support",
            "customer support",
        ],
    }

    found = []

    for category, terms in patterns.items():
        matches = [term for term in terms if term in text]

        if matches:
            found.append({
                "category": category,
                "matches": matches
            })

    return found
