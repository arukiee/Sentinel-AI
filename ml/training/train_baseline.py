
from pathlib import Path

import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)


# 1. Load dataset
PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_PATH = PROJECT_ROOT / "ml" / "data" / "cleaned_emails.csv"
MODEL_PATH = PROJECT_ROOT / "ml" / "artifacts" / "phishing_classifier.joblib"

df = pd.read_csv(DATA_PATH)

X = df["Email Text"]
y = df["label"]

print("Dataset loaded:", len(df), "emails")


# 2. Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTRAINING RECORDS:", len(X_train))
print("TESTING RECORDS:", len(X_test))


# 3. Build ML pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2),
            min_df=2,
            max_features=50000,
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    )
])


# 4. Train model
print("\nTraining baseline model...")

model.fit(X_train, y_train)

print("Training complete!")


# 5. Evaluate model
y_pred = model.predict(X_test)

print("\n========== MODEL EVALUATION ==========")

print("\nACCURACY:")
print(accuracy_score(y_test, y_pred))

print("\nCLASSIFICATION REPORT:")
print(
    classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Safe Email", "Phishing Email"],
        zero_division=0
    )
)

print("\nCONFUSION MATRIX:")
print(
    confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1]
    )
)


# 6. Save trained model
MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

joblib.dump(model, MODEL_PATH)

print("\nMODEL SAVED TO:")
print(MODEL_PATH)
