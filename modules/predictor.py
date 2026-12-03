
import joblib
from pathlib import Path

from modules.preprocessing import preprocess_email

# Get project folder path
BASE_DIR = Path(__file__).resolve().parent.parent

# Load trained model and vectorizer
model = joblib.load(BASE_DIR / "models" / "email_classifier.pkl")
vectorizer = joblib.load(BASE_DIR / "models" / "email_vectorizer.pkl")


def predict_email(email_text):

    cleaned_text = preprocess_email(email_text)

    if not cleaned_text:
        raise ValueError("Email content is empty.")

    # Convert email into numerical features
    email_vector = vectorizer.transform([cleaned_text])

    # Predict email category
    prediction = int(model.predict(email_vector)[0])

    # Get phishing probability
    probabilities = model.predict_proba(email_vector)[0]
    phishing_index = list(model.classes_).index(1)

    phishing_probability = float(probabilities[phishing_index]) * 100

    return {
        "label": "Phishing" if prediction == 1 else "Safe",
        "prediction": prediction,
        "phishing_probability": round(phishing_probability, 2)
    }
