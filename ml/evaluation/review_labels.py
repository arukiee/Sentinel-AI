"""Summarize reviewed labels and optionally export a blinded holdout sample."""

import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split


ML_DIR = Path(__file__).resolve().parents[1]
EVALUATION_DIR = ML_DIR / "evaluation"
EMAIL_COLUMN = "Email Text"
CATEGORIES = ["legitimate", "spam", "phishing", "uncertain"]
DATASET_LABELS = {0: "Safe", 1: "Phishing"}
SEED = 42


def load_reviews(filename, text_column, label_column):
    reviews = pd.read_csv(
        EVALUATION_DIR / filename,
        usecols=[text_column, label_column, "reviewed_category"],
        keep_default_na=False,
    ).rename(columns={text_column: EMAIL_COLUMN, label_column: "label"})
    reviews["reviewed_category"] = reviews["reviewed_category"].str.strip().str.lower()
    valid = (
        reviews["label"].isin(DATASET_LABELS)
        & reviews["reviewed_category"].isin(CATEGORIES)
        & reviews[EMAIL_COLUMN].str.strip().ne("")
    )
    if not valid.all():
        raise ValueError(f"{filename} contains {int((~valid).sum())} invalid review rows")
    return reviews


def print_summary(title, reviews):
    counts = pd.crosstab(
        reviews["label"].map(DATASET_LABELS), reviews["reviewed_category"]
    ).reindex(index=list(DATASET_LABELS.values()), columns=CATEGORIES, fill_value=0)
    counts["total"] = counts.sum(axis=1)
    counts.index.name = "Dataset label"
    print(f"\n{title}\n{counts.to_string()}")


def email_keys(text):
    return text.str.replace(r"\s+", " ", regex=True).str.strip()


def review_pool(reviewed_text):
    dataset = pd.read_csv(
        ML_DIR / "data" / "cleaned_emails.csv",
        usecols=[EMAIL_COLUMN, "label"],
    )
    # Mirror train_baseline.py before filtering so the holdout membership is preserved.
    train, holdout = train_test_split(
        dataset, test_size=0.20, random_state=SEED, stratify=dataset["label"]
    )
    excluded_keys = pd.concat([email_keys(train[EMAIL_COLUMN]), email_keys(reviewed_text)])
    holdout = holdout.assign(email_key=email_keys(holdout[EMAIL_COLUMN]))
    eligible = holdout.loc[~holdout["email_key"].isin(excluded_keys)]
    return eligible.drop_duplicates(subset="email_key")


def export_review_batch(output, per_label, eligible):
    available = eligible["label"].value_counts().reindex(DATASET_LABELS, fill_value=0)
    if available.min() < per_label:
        raise ValueError(f"Requested {per_label} per label but only {available.to_dict()} are available")

    batch = eligible.groupby("label").sample(n=per_label, random_state=SEED)
    batch = batch.sample(frac=1, random_state=SEED)[[EMAIL_COLUMN]]
    batch.index.name = "dataset_row"
    batch["reviewed_category"] = ""
    with output.open("x", encoding="utf-8-sig", newline="") as handle:
        batch.to_csv(handle)
    print(f"\nExported {len(batch)} emails for blinded review to {output}")


def evaluate_review_batch(path, eligible):
    batch = pd.read_csv(path, keep_default_na=False).set_index("dataset_row")
    if batch.empty or not batch.index.is_unique or not batch.index.isin(eligible.index).all():
        raise ValueError("Evaluation requires unique row IDs from the blinded baseline holdout")
    expected = eligible.loc[batch.index]
    if not email_keys(batch[EMAIL_COLUMN]).equals(email_keys(expected[EMAIL_COLUMN])):
        raise ValueError("The reviewed text does not match the original holdout rows")
    batch["label"] = expected["label"]
    batch["reviewed_category"] = batch["reviewed_category"].str.strip().str.lower()
    if not batch["reviewed_category"].isin(CATEGORIES).all():
        raise ValueError("Complete all rows with one of: " + ", ".join(CATEGORIES))
    print_summary("Blinded baseline holdout", batch)

    reviewed = batch[batch["reviewed_category"].ne("uncertain")]
    truth = reviewed["reviewed_category"].eq("phishing")
    if truth.nunique() < 2:
        print("Score evaluation requires at least one phishing and one non-phishing review.")
        return
    # This fixed threshold is the baseline default, not tuned on this evaluation set.
    model = joblib.load(ML_DIR / "artifacts" / "phishing_classifier.joblib")
    scores = model.predict_proba(expected.loc[reviewed.index, EMAIL_COLUMN])[:, list(model.classes_).index(1)]
    reviewed = reviewed.assign(flagged=scores >= 0.50)
    counts = pd.crosstab(
        reviewed["reviewed_category"], reviewed["flagged"]
    ).reindex(index=CATEGORIES[:-1], columns=[False, True], fill_value=0)
    counts.columns = ["Below 0.50", "At or above 0.50"]
    print(f"\nBaseline flags by reviewed category\n{counts.to_string()}")
    precision, recall, f1, _ = precision_recall_fscore_support(
        truth, reviewed["flagged"], average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(truth, reviewed["flagged"], labels=[False, True]).ravel()
    print("\nPhishing vs. legitimate or spam at the fixed 0.50 threshold")
    print(f"Precision {precision:.3f} | Recall {recall:.3f} | F1 {f1:.3f}")
    print(f"True negatives {tn} | False positives {fp} | False negatives {fn} | True positives {tp}")
    print(f"Average precision on this stratified batch: {average_precision_score(truth, scores):.3f}")
    print(f"Brier score against reviewed phishing labels: {brier_score_loss(truth, scores):.3f}")
    print(f"Uncertain reviews excluded from score evaluation: {len(batch) - len(reviewed)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    batch_action = parser.add_mutually_exclusive_group()
    batch_action.add_argument("--export", type=Path, help="Path for a new review CSV")
    batch_action.add_argument("--evaluate", type=Path, help="Path to a completed blinded review CSV")
    parser.add_argument("--per-label", type=int, default=50, help="Sample size per dataset label")
    args = parser.parse_args()
    if args.per_label < 1:
        parser.error("--per-label must be positive")

    try:
        audit = load_reviews("random_audit_sample_clean.csv", EMAIL_COLUMN, "label")
        errors = load_reviews("misclassified_emails_master.csv", "email", "actual")
        print_summary("Stratified random audit", audit)
        print_summary("Baseline errors selected for review", errors)
        if args.export or args.evaluate:
            reviewed_text = pd.concat([audit[EMAIL_COLUMN], errors[EMAIL_COLUMN]])
            eligible = review_pool(reviewed_text)
            if args.export:
                export_review_batch(args.export, args.per_label, eligible)
            else:
                evaluate_review_batch(args.evaluate, eligible)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
