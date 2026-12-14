
from datasets import load_dataset
import pandas as pd

ds = load_dataset("zefang-liu/phishing-email-dataset")
df = ds["train"].to_pandas()

# Remove empty email content for this investigation
df["Email Text"] = df["Email Text"].astype("string").str.strip()

df = df[
    df["Email Text"].notna()
    & (df["Email Text"] != "")
].copy()

print("\n1. RECORDS AFTER REMOVING EMPTY EMAILS")
print(len(df))

# Count duplicate email contents
print("\n2. DUPLICATE EMAIL RECORDS")
print(df["Email Text"].duplicated().sum())

# Check whether identical emails have conflicting labels
label_counts = df.groupby("Email Text")["Email Type"].nunique()

conflicting_emails = label_counts[label_counts > 1]

print("\n3. EMAILS WITH CONFLICTING LABELS")
print(len(conflicting_emails))

# Check how many unique emails remain
print("\n4. UNIQUE EMAILS")
print(df["Email Text"].nunique())

# Show conflicting examples, if any
if len(conflicting_emails) > 0:
    print("\n5. CONFLICTING EXAMPLES")

    examples = conflicting_emails.index[:3]

    for email in examples:
        print("\nEMAIL:")
        print(email[:300])

        print("LABELS:")
        print(df[df["Email Text"] == email]["Email Type"].unique())
