
import csv
from collections import Counter

csv.field_size_limit(2147483647)

input_path = "ml/evaluation/random_audit_sample.csv"
output_path = "ml/evaluation/random_audit_sample_clean.csv"

with open(input_path, newline="", encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f, delimiter="\t"))

# Keep only actual email records with valid original labels.
clean_rows = [
    {
        "Email Text": row["Email Text"],
        "label": row["label"].strip(),
        "reviewed_category": (row["reviewed_category"] or "").strip().lower()
    }
    for row in rows
    if row.get("label", "").strip() in {"0", "1"}
    and (row.get("Email Text") or "").strip()
]

print("VALID EMAILS:", len(clean_rows))

categories = Counter(r["reviewed_category"] for r in clean_rows)
print("CATEGORIES:", categories)

unreviewed = sum(not r["reviewed_category"] for r in clean_rows)
print("UNREVIEWED:", unreviewed)

if len(clean_rows) != 40 or unreviewed:
    print("STOP: Audit needs further checking.")
else:
    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Email Text", "label", "reviewed_category"]
        )
        writer.writeheader()
        writer.writerows(clean_rows)

    print("CLEAN AUDIT SAVED:", output_path)
