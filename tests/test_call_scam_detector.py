import sys
from pathlib import Path
import joblib

# Add the main project directory to Python's import path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from call_scam_detector import preprocess_text

MODEL_PATH = ROOT_DIR / "models" / "phone_call_scam_model.joblib"


def load_detector():
    assert MODEL_PATH.exists(), "Model file not found"
    return joblib.load(MODEL_PATH)


def test_model_loads():
    detector = load_detector()
    assert "model" in detector
    assert "vectorizer" in detector


def test_classifier_type():
    detector = load_detector()
    assert type(detector["model"]).__name__ == "LinearSVC"


def test_vectorizer_type():
    detector = load_detector()
    assert type(detector["vectorizer"]).__name__ == "TfidfVectorizer"


def test_scam_prediction():
    detector = load_detector()
    text = "Your bank account will be blocked. Tell me your OTP immediately."

    cleaned_text = preprocess_text(text)
    features = detector["vectorizer"].transform([cleaned_text])
    prediction = detector["model"].predict(features)

    assert prediction[0] == 1


def test_normal_prediction():
    detector = load_detector()
    text = "Your parcel will be delivered tomorrow. Thank you."

    cleaned_text = preprocess_text(text)
    features = detector["vectorizer"].transform([cleaned_text])
    prediction = detector["model"].predict(features)

    assert prediction[0] == 0
