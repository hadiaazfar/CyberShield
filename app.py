
import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from call_scam_detector import CallScamDetector, find_indicators

ROOT = Path(__file__).parent
HISTORY_PATH = ROOT / "data" / "scan_history.json"
MODEL_PATH = ROOT / "models" / "phone_call_scam_model.joblib"

st.set_page_config(
    page_title="CyberShield AI | Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# =====================================================
# CYBERSHIELD AI - CYBERSECURITY UI THEME
# =====================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #08111F;
    --panel: #101F31;
    --panel2: #13263B;
    --cyan: #00D4FF;
    --text: #E6F1FF;
    --muted: #91A8C0;
    --border: #1B3B55;
}

.stApp {
    background: var(--bg);
    color: var(--text);
    font-family: 'Inter', sans-serif;
}

[data-testid="stHeader"] {
    background: rgba(8,17,31,0.9);
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1450px;
}

[data-testid="stSidebar"] {
    background: #0B1829;
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] > div:first-child {
    padding-top: 1.5rem;
}

[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {
    color: var(--muted);
}

h1, h2, h3 {
    color: var(--text) !important;
    font-weight: 700 !important;
}

p, label, li {
    color: #C4D4E5;
}

.cyber-logo {
    font-size: 25px;
    font-weight: 800;
    color: var(--cyan);
    letter-spacing: -1px;
}

.cyber-tag {
    color: var(--muted);
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
}

.hero {
    background: linear-gradient(120deg, #112C45, #0D192B 70%);
    border: 1px solid #1B4764;
    border-radius: 18px;
    padding: 32px;
    margin-bottom: 24px;
    position: relative;
}

.hero-tag {
    color: var(--cyan);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 2px;
    text-transform: uppercase;
}

.hero-title {
    color: #FFFFFF;
    font-size: 35px;
    font-weight: 800;
    margin: 12px 0 8px 0;
}

.hero-desc {
    color: #A9C1D8;
    font-size: 15px;
}

.metric-card {
    background: linear-gradient(145deg, #142A40, #0F1D30);
    border: 1px solid var(--border);
    border-radius: 15px;
    padding: 20px;
    min-height: 125px;
}

.metric-icon {
    font-size: 23px;
    margin-bottom: 12px;
}

.metric-label {
    color: var(--muted);
    font-size: 13px;
}

.metric-value {
    color: var(--cyan);
    font-size: 29px;
    font-weight: 800;
    margin-top: 5px;
}

.panel {
    background: #101F31;
    border: 1px solid var(--border);
    border-radius: 15px;
    padding: 22px;
}

.panel-heading {
    color: var(--cyan);
    font-weight: 700;
    font-size: 16px;
    margin-bottom: 12px;
}

.status-line {
    background: #102B2C;
    border: 1px solid #17615C;
    border-radius: 10px;
    padding: 12px;
    color: #61E5B2;
    font-size: 13px;
}

.stTextArea textarea {
    background: #0B192A !important;
    color: #E6F1FF !important;
    border: 1px solid #24516C !important;
    border-radius: 12px !important;
    font-size: 14px !important;
}

.stTextArea textarea:focus {
    border: 1px solid var(--cyan) !important;
    box-shadow: 0 0 10px rgba(0,212,255,0.15) !important;
}

.stButton > button {
    background: linear-gradient(100deg, #00BDEB, #00D4FF);
    color: #061321 !important;
    border: none;
    border-radius: 10px;
    font-weight: 800;
    min-height: 46px;
    transition: 0.25s;
}

.stButton > button:hover {
    background: #70E8FF;
    box-shadow: 0 0 18px rgba(0,212,255,0.35);
    transform: translateY(-1px);
}

.stDownloadButton > button {
    background: #142B42;
    color: var(--cyan);
    border: 1px solid #24516C;
    border-radius: 9px;
}

div[data-testid="stMetric"] {
    background: #12243A;
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px;
}

div[data-testid="stMetric"] label {
    color: var(--muted);
}

div[data-testid="stMetric"] [data-testid="stMetricValue"] {
    color: var(--cyan);
}

.result-scam {
    background: #321B27;
    border: 1px solid #A63D55;
    border-radius: 14px;
    padding: 22px;
    margin: 12px 0;
}

.result-safe {
    background: #102D2B;
    border: 1px solid #258B70;
    border-radius: 14px;
    padding: 22px;
    margin: 12px 0;
}

.result-title {
    font-size: 22px;
    font-weight: 800;
    margin-bottom: 5px;
}

.result-sub {
    color: #C3D2DF;
    font-size: 13px;
}

.indicator-card {
    background: #13263B;
    border: 1px solid #23445F;
    border-radius: 10px;
    padding: 13px;
    margin: 8px 0;
}

.footer {
    text-align: center;
    color: #657F99;
    font-size: 12px;
    padding-top: 25px;
    border-top: 1px solid #1B344A;
    margin-top: 35px;
}

hr {
    border-color: #1B344A;
}

[data-testid="stDataFrame"] {
    border: 1px solid var(--border);
    border-radius: 10px;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# HISTORY FUNCTIONS
# =====================================================

def read_history():
    if not HISTORY_PATH.exists():
        return []

    try:
        data = json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_history(records):
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)

    HISTORY_PATH.write_text(
        json.dumps(records[-300:], indent=2),
        encoding="utf-8"
    )


@st.cache_resource
def get_detector():
    return CallScamDetector(MODEL_PATH).load()


history = read_history()


# =====================================================
# SIDEBAR
# =====================================================

with st.sidebar:

    st.markdown(
        '<div class="cyber-logo">🛡️ CyberShield AI</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="cyber-tag">Intelligent Threat Protection</div>',
        unsafe_allow_html=True
    )

    st.write("")
    st.divider()

    st.markdown("### NAVIGATION")

    page = st.radio(
        "Select Module",
        [
            "Overview",
            "Detect a Call",
            "Scan History",
            "Model Information"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    if MODEL_PATH.exists():
        st.markdown(
            '<div class="status-line">● ML ENGINE ONLINE</div>',
            unsafe_allow_html=True
        )
    else:
        st.warning("Model file not found")

    st.write("")
    st.caption("CLASSIFIER: Linear SVM")
    st.caption("FEATURE ENGINE: TF-IDF")
    st.caption("MODE: LOCAL ANALYSIS")

    st.divider()

    st.caption("CyberShield AI v1.0")
    st.caption("University AI Project")


# =====================================================
# OVERVIEW PAGE
# =====================================================

if page == "Overview":

    total = len(history)
    scams = sum(
        1 for item in history
        if item.get("prediction") == "Scam"
    )
    safe = total - scams

    st.markdown("""
    <div class="hero">
        <div class="hero-tag">● CYBERSECURITY OPERATIONS CENTER</div>
        <div class="hero-title">CyberShield AI</div>
        <div class="hero-desc">
            Intelligent Phone Call Scam Detection System
            <br><br>
            Analyze suspicious conversations using Machine Learning
            and identify potential social engineering threats.
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("### SYSTEM OVERVIEW")
    st.write("Your threat detection activity at a glance.")

    c1, c2, c3 = st.columns(3)

    metrics = [
        (c1, "📊", "TOTAL SCANS", total),
        (c2, "🚨", "SCAM DETECTIONS", scams),
        (c3, "🛡️", "NON-SCAM RESULTS", safe),
    ]

    for col, icon, label, value in metrics:
        with col:
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-icon">{icon}</div>
                    <div class="metric-label">{label}</div>
                    <div class="metric-value">{value}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

    st.write("")
    left, right = st.columns([1.2, 1])

    with left:
        st.markdown("""
        <div class="panel">
            <div class="panel-heading">⚡ INTELLIGENCE ENGINE</div>
            <p>CyberShield AI analyzes phone call transcripts through:</p>
            <p>◈ Text preprocessing and normalization</p>
            <p>◈ TF-IDF feature extraction</p>
            <p>◈ Linear Support Vector Machine classification</p>
            <p>◈ Keyword-based threat indicators</p>
            <p>◈ SVM decision score analysis</p>
        </div>
        """, unsafe_allow_html=True)

    with right:
        st.markdown("""
        <div class="panel">
            <div class="panel-heading">🛡️ QUICK ACCESS</div>
            <p><b>Detection Module</b></p>
            <p>Analyze suspicious phone conversations.</p>
            <hr>
            <p><b>Scan History</b></p>
            <p>Review previous scan results.</p>
            <hr>
            <p><b>Model Information</b></p>
            <p>Explore the machine learning configuration.</p>
        </div>
        """, unsafe_allow_html=True)

    st.write("")
    st.info(
        "Navigate to DETECT A CALL from the sidebar to begin transcript analysis."
    )

    if history:
        st.markdown("### RECENT ACTIVITY")

        recent = pd.DataFrame(history[-5:][::-1])

        if "timestamp" in recent.columns:
            columns = [
                c for c in
                ["timestamp", "prediction", "decision_score"]
                if c in recent.columns
            ]

            st.dataframe(
                recent[columns],
                use_container_width=True,
                hide_index=True
            )


# =====================================================
# DETECT A CALL PAGE
# =====================================================

elif page == "Detect a Call":

    st.markdown("## 📡 THREAT DETECTION MODULE")

    st.caption(
        "PHONE CALL INTELLIGENCE / TRANSCRIPT ANALYSIS"
    )

    st.markdown("""
    <div class="panel">
        <div class="panel-heading">◈ TRANSCRIPT SCANNER</div>
        <p>
        Insert the conversation transcript below.
        The trained machine learning model will analyze
        the text and classify it as Scam or Non-Scam.
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.write("")

    transcript = st.text_area(
        "CALL TRANSCRIPT INPUT",
        height=240,
        placeholder=(
            "Caller: Hello, I am calling from your bank...\n"
            "Caller: Your account requires verification...\n"
            "Paste your conversation transcript here."
        ),
        help=(
            "Remove personal information such as phone numbers, "
            "account numbers and names before analysis."
        )
    )

    st.caption("SUPPORTED INPUT: Written phone-call transcripts")

    analyze = st.button(
        "⚡ ANALYZE TRANSCRIPT",
        type="primary",
        use_container_width=True
    )

    if analyze:

        if not transcript.strip():
            st.warning("Please enter a transcript before starting analysis.")

        else:
            try:
                with st.spinner("Analyzing transcript with ML engine..."):

                    detector = get_detector()

                    result = detector.predict(transcript)
                    indicators = find_indicators(transcript)

                label = result["label"]

                st.write("")
                st.markdown("### ANALYSIS RESULTS")

                if label == "Scam":

                    st.markdown("""
                    <div class="result-scam">
                        <div class="result-title">
                            🚨 POTENTIAL SCAM DETECTED
                        </div>
                        <div class="result-sub">
                            The machine learning model classified this
                            conversation as a potential scam.
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                else:

                    st.markdown("""
                    <div class="result-safe">
                        <div class="result-title">
                            🛡️ NON-SCAM PREDICTION
                        </div>
                        <div class="result-sub">
                            The machine learning model classified
                            this conversation as non-scam.
                            This does not guarantee safety.
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                a, b, c = st.columns(3)

                a.metric("MODEL PREDICTION", label)

                b.metric(
                    "SVM DECISION SCORE",
                    f'{result["decision_score"]:.4f}'
                )

                c.metric(
                    "FEATURE COUNT",
                    f'{result["feature_count"]:,}'
                )

                st.caption(
                    "The SVM decision score is not a probability "
                    "or confidence percentage."
                )

                st.write("")
                st.markdown("### 🔎 THREAT INDICATORS")

                if indicators:

                    for item in indicators:

                        matches = ", ".join(item["matches"])

                        st.markdown(
                            f"""
                            <div class="indicator-card">
                                <b>⚠️ {item["category"]}</b>
                                <br>
                                <span style="color:#A9C1D8;">
                                    Detected phrases: {matches}
                                </span>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                else:
                    st.info(
                        "No phrases from the built-in indicator list "
                        "were detected. This does not prove the call is safe."
                    )

                st.write("")

                st.warning(
                    "SECURITY REMINDER: Never share OTPs, PINs, passwords "
                    "or banking information with unexpected callers. "
                    "Verify requests using the organization's official number."
                )

                # Save scan metadata only

                history.append({
                    "timestamp": datetime.now().astimezone().isoformat(
                        timespec="seconds"
                    ),
                    "prediction": label,
                    "decision_score": round(
                        result["decision_score"], 6
                    ),
                    "character_count": len(transcript),
                })

                save_history(history)

                st.success("Analysis completed. Scan metadata saved.")

            except Exception as exc:

                st.error(f"Analysis failed: {exc}")

                st.info(
                    "Check the model file, saved vectorizer and "
                    "installed project dependencies."
                )


# =====================================================
# SCAN HISTORY PAGE
# =====================================================

elif page == "Scan History":

    st.markdown("## 🕘 SCAN HISTORY")

    st.caption("REVIEW PREVIOUS THREAT ANALYSIS ACTIVITY")

    if not history:

        st.info("No scan records available yet.")

    else:

        frame = pd.DataFrame(history[::-1])

        scams = sum(
            1 for item in history
            if item.get("prediction") == "Scam"
        )

        safe = len(history) - scams

        c1, c2 = st.columns(2)

        c1.metric("TOTAL RECORDED SCANS", len(history))
        c2.metric("SCAM DETECTIONS", scams)

        st.write("")

        st.markdown("### ACTIVITY LOG")

        st.dataframe(
            frame,
            use_container_width=True,
            hide_index=True
        )

        csv = pd.DataFrame(history).to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "⬇ DOWNLOAD SCAN HISTORY",
            csv,
            "cybershield_call_scan_history.csv",
            "text/csv"
        )

        st.write("")

        if st.button("🗑 CLEAR SCAN HISTORY"):

            save_history([])
            st.success("Scan history cleared.")
            st.rerun()

        st.caption(
            "Only scan metadata is stored. Transcript text is not saved."
        )


# =====================================================
# MODEL INFORMATION PAGE
# =====================================================

elif page == "Model Information":

    st.markdown("## 🧠 MACHINE LEARNING ENGINE")

    st.caption("MODEL CONFIGURATION / TECHNICAL INFORMATION")

    st.markdown("### CLASSIFIER CONFIGURATION")

    st.markdown("""
    | COMPONENT | CONFIGURATION |
    |---|---|
    | Classifier | Linear Support Vector Machine |
    | Hyperparameter C | 0.5 |
    | Text Representation | TF-IDF |
    | N-gram Range | Unigrams and Bigrams (1, 2) |
    | Maximum Features | 30,000 |
    | Minimum Document Frequency | 2 |
    | Sublinear TF | Enabled |
    | Class Weight | Balanced |
    | Label 0 | Non-Scam |
    | Label 1 | Scam |
    """)

    st.write("")

    st.markdown("### TEXT PREPROCESSING")

    st.markdown("""
    - Convert text to lowercase.
    - Replace URLs with a common URL token.
    - Remove punctuation and special characters.
    - Normalize extra whitespace.
    """)

    st.markdown("### MODEL EVALUATION")

    st.warning(
        "The training experiment reported 100% accuracy on 110 test samples. "
        "This is the observed result on that test split, not a guarantee "
        "of real-world performance. Independent external testing is important."
    )

    st.markdown("### MODEL LIMITATIONS")

    st.markdown("""
    - The model analyzes written transcripts, not live audio.
    - Performance depends on the quality and representativeness of training data.
    - New scam techniques and transcription errors may affect predictions.
    - Keyword indicators are supporting heuristics, not the ML classifier.
    """)

    st.write("")

    st.markdown("### MODEL STATUS")

    if MODEL_PATH.exists():

        try:

            detector = get_detector()

            st.success("SAVED MODEL BUNDLE LOADED SUCCESSFULLY")

            a, b = st.columns(2)

            a.metric(
                "VOCABULARY SIZE",
                f'{len(detector.vectorizer.vocabulary_):,}'
            )

            b.metric(
                "CLASSIFIER",
                type(detector.model).__name__
            )

        except Exception as exc:

            st.error(f"Model loading issue: {exc}")

    else:

        st.warning(
            "Add phone_call_scam_model.joblib to the models folder."
        )


# =====================================================
# FOOTER
# =====================================================

st.markdown("""
<div class="footer">
    🛡️ CYBERSHIELD AI &nbsp; | &nbsp;
    PHONE CALL SCAM DETECTION SYSTEM
    <br><br>
    MACHINE LEARNING • THREAT INTELLIGENCE • DIGITAL SECURITY
    <br>
    Educational University Project
</div>
""", unsafe_allow_html=True)
