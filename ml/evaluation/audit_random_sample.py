
import csv
import random
import sys

limit = sys.maxsize

while True:
    try:
        csv.field_size_limit(limit)
        break
    except OverflowError:
        limit //= 10
input_path = "ml/data/cleaned_emails.csv"
output_path = "ml/evaluation/random_audit_sample.csv"

with open(input_path, newline="", encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f))

safe = [r for r in rows if r["label"] == "0"]
phishing = [r for r in rows if r["label"] == "1"]

random.seed(42)

sample = (
    random.sample(safe, 20) +
    random.sample(phishing, 20)
)

random.shuffle(sample)

with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=["Email Text", "label", "reviewed_category"]
    )
    writer.writeheader()

    for row in sample:
        writer.writerow({
            "Email Text": row["Email Text"],
            "label": row["label"],
            "reviewed_category": ""
        })

print("Random audit sample created!")
print("Safe emails:", 20)
print("Phishing-labelled emails:", 20)
print("Total:", len(sample))
