
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

from modules.dataset_loader import load_dataset


# 1. Load the public dataset
print("Loading dataset...")

df = load_dataset("data/dataset/public_email.csv")

X = df["body"]
y = df["label"]


# 2. Split into training and testing data
print("\nSplitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# 3. Convert email text into numerical features
print("\nExtracting email features...")

vectorizer = TfidfVectorizer(
    max_features=5000,
    ngram_range=(1, 2),
    stop_words="english"
)

X_train_vectors = vectorizer.fit_transform(X_train)
X_test_vectors = vectorizer.transform(X_test)


# 4. Train the Logistic Regression model
print("\nTraining ML model...")

model = LogisticRegression(max_iter=1000)

model.fit(X_train_vectors, y_train)


# 5. Evaluate the model
print("\nEvaluating model...")

predictions = model.predict(X_test_vectors)

print("\nAccuracy:", accuracy_score(y_test, predictions))

print("\nClassification Report:")
print(classification_report(y_test, predictions, target_names=["Safe", "Phishing"]))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))


# 6. Save the trained model and vectorizer
os.makedirs("models", exist_ok=True)

joblib.dump(model, "models/email_classifier.pkl")
joblib.dump(vectorizer, "models/email_vectorizer.pkl")

print("\nModel and vectorizer saved successfully!")
