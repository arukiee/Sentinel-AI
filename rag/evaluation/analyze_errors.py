
from sklearn.metrics import precision_score, recall_score, f1_score
from pathlib import Path

import joblib
import pandas as pd

from sklearn.model_selection import train_test_split


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_PATH = PROJECT_ROOT / "ml" / "data" / "cleaned_emails.csv"
MODEL_PATH = PROJECT_ROOT / "ml" / "artifacts" / "phishing_classifier.joblib"

# Load dataset and trained model
df = pd.read_csv(DATA_PATH)
model = joblib.load(MODEL_PATH)

X = df["Email Text"]
y = df["label"]

# Recreate the exact same test split
_, X_test, _, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Generate predictions
predictions = model.predict(X_test)
phishing_probabilities = model.predict_proba(X_test)[:, 1]
print("\n========== THRESHOLD COMPARISON ==========")

for threshold in [0.30, 0.40, 0.50, 0.60]:

    threshold_predictions = (
        phishing_probabilities >= threshold
    ).astype(int)

    precision = precision_score(
        y_test,
        threshold_predictions
    )

    recall = recall_score(
        y_test,
        threshold_predictions
    )

    f1 = f1_score(
        y_test,
        threshold_predictions
    )

    print(f"\nThreshold: {threshold}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1 Score:  {f1:.4f}")
# Create results table
results = pd.DataFrame({
    "email": X_test,
    "actual": y_test,
    "predicted": predictions,
    "phishing_probability": phishing_probabilities
})
# Analyze confidence of incorrect predictions
misclassified = results[
    results["actual"] != results["predicted"]
].copy()

false_negatives = misclassified[
    misclassified["actual"] == 1
].sort_values("phishing_probability")

false_positives = misclassified[
    misclassified["actual"] == 0
].sort_values(
    "phishing_probability",
    ascending=False
)

print("\n========== FALSE NEGATIVE CONFIDENCE ==========")
print(
    false_negatives[
        ["actual", "predicted", "phishing_probability"]
    ].to_string(index=False)
)

print("\n========== FALSE POSITIVE CONFIDENCE ==========")
print(
    false_positives[
        ["actual", "predicted", "phishing_probability"]
    ].to_string(index=False)
)
# Separate false negatives and false positives
misclassified = results[
    results["actual"] != results["predicted"]
].copy()

false_negatives = misclassified[
    misclassified["actual"] == 1
].sort_values(
    by="phishing_probability",
    ascending=True
)

false_positives = misclassified[
    misclassified["actual"] == 0
].sort_values(
    by="phishing_probability",
    ascending=False
)

output_path = (
    PROJECT_ROOT /
    "ml" /
    "evaluation" /
    "misclassified_emails.csv"
)

misclassified.to_csv(output_path, index=False)

print("\n========== MOST CONFIDENT FALSE NEGATIVES ==========")
print(
    false_negatives[
        ["actual", "predicted", "phishing_probability"]
    ].head(10).to_string(index=False)
)

print("\n========== MOST CONFIDENT FALSE POSITIVES ==========")
print(
    false_positives[
        ["actual", "predicted", "phishing_probability"]
    ].head(10).to_string(index=False)
)

print("\nSaved:", output_path)
print("\nFALSE NEGATIVES:", len(false_negatives))
print("FALSE POSITIVES:", len(false_positives))


print("\n========== MISSED PHISHING EMAILS ==========")

for index, row in enumerate(false_negatives.head(10).itertuples(), 1):
    print(f"\nExample {index}")
    print(row.email[:500])


print("\n========== INCORRECTLY FLAGGED SAFE EMAILS ==========")

for index, row in enumerate(false_positives.head(10).itertuples(), 1):
    print(f"\nExample {index}")
    print(row.email[:500])


# Save all misclassified examples for further investigation
# Save all misclassified examples
misclassified = results[
    results["actual"] != results["predicted"]
].copy()

misclassified = misclassified.sort_values(
    by="phishing_probability",
    ascending=False
)

output_path = (
    PROJECT_ROOT /
    "ml" /
    "evaluation" /
    "misclassified_emails.csv"
)

misclassified.to_csv(output_path, index=False)

print("\n========== HIGH-CONFIDENCE ERRORS ==========")

print(
    misclassified[
        ["actual", "predicted", "phishing_probability"]
    ].head(10).to_string(index=False)
)

print("\nSaved:", output_path)
