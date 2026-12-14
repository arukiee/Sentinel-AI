import csv
from collections import Counter

original_path = "ml/evaluation/misclassified_emails.csv"
review_path = "ml/evaluation/emails_to_review.csv"
output_path = "ml/evaluation/misclassified_emails_master.csv"

def load_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

original = load_csv(original_path)
additional = load_csv(review_path)

# Match each email using its content and original labels.
review_map = {
    (r["email"], r["actual"], r["predicted"]):
    (r.get("reviewed_category") or "").strip().lower()
    for r in additional
}

unmatched = 0

for row in original:
    key = (row["email"], row["actual"], row["predicted"])

    if not (row.get("reviewed_category") or "").strip():
        category = review_map.get(key, "")
        if category:
            row["reviewed_category"] = category
        else:
            unmatched += 1

if unmatched:
    print("STOP: Could not match", unmatched, "emails.")
    print("No master file created.")
else:
    fields = [
        "email", "actual", "predicted",
        "phishing_probability", "reviewed_category"
    ]

    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=fields,
            extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(original)

    categories = [
        (r.get("reviewed_category") or "").strip().lower()
        for r in original
    ]

    print("MERGE SUCCESSFUL")
    print("Total emails:", len(original))
    print("Unreviewed:", sum(not c for c in categories))
    print("Categories:", Counter(c for c in categories if c))
    print("Saved to:", output_path)
