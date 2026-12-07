# CyberShield AI — Phone Call Scam Detection

A standalone Streamlit application for screening written phone-call transcripts using a previously trained TF-IDF + Linear SVM model.

## Features
- Transcript-based Scam / Non-Scam prediction
- Saved TF-IDF vectorizer and LinearSVC model bundle
- SVM decision margin (not presented as a probability)
- Heuristic suspicious-phrase indicators
- Local scan history and CSV export
- Model information and limitations

## Setup (Windows PowerShell)

1. Create and activate a virtual environment:

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

2. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

3. Copy your trained model file into:

   `models/phone_call_scam_model.joblib`

   The expected saved bundle is a dictionary containing `vectorizer`, `model`, and optionally `labels`.

4. Run the app:

   ```powershell
   streamlit run app.py
   ```

## Model details
- Classifier: LinearSVC
- Selected C: 0.5
- TF-IDF: unigram and bigram features
- Maximum features: 30,000
- Minimum document frequency: 2
- Sublinear term frequency: enabled
- Class weights: balanced

The app uses the vectorizer stored in the model bundle. It does not refit TF-IDF on user input.

## Important
The reported 100% test accuracy was observed on a held-out set of 110 samples. It does not establish perfect real-world performance. Independent external evaluation is required.

This application analyzes text transcripts only; it does not record or analyze live phone calls. Keyword indicators are heuristic hints and do not alter the model prediction. Do not rely on the output as the sole basis for financial or security decisions.
