
from datasets import load_dataset
import pandas as pd

# 1. Load dataset
ds = load_dataset("zefang-liu/phishing-email-dataset")
df = ds["train"].to_pandas()

# 2. Clean email text
df["Email Text"] = df["Email Text"].astype("string").str.strip()

df = df[
    df["Email Text"].notna()
    & (df["Email Text"] != "")
].copy()

# 3. Identify emails with conflicting labels
label_counts = df.groupby("Email Text")["Email Type"].nunique()
conflicting_emails = label_counts[label_counts > 1].index

print("Conflicting email groups removed:", len(conflicting_emails))

# 4. Remove conflicting email groups
df = df[~df["Email Text"].isin(conflicting_emails)].copy()

# 5. Remove exact duplicate emails
df = df.drop_duplicates(subset=["Email Text"], keep="first")

# 6. Remove unnecessary index column
df = df.drop(columns=["Unnamed: 0"], errors="ignore")

# 7. Convert labels into numeric values
label_mapping = {
    "Safe Email": 0,
    "Phishing Email": 1
}

df["label"] = df["Email Type"].map(label_mapping)

# 8. Check for unexpected labels
if df["label"].isna().any():
    raise ValueError("Unexpected labels found in the dataset.")

# 9. Keep only the columns required for training
df = df[["Email Text", "label"]]

# 10. Save cleaned dataset
output_path = "ml/data/cleaned_emails.csv"
df.to_csv(output_path, index=False)

print("\nDATASET CLEANING COMPLETE")
print("Final dataset shape:", df.shape)

print("\nLabel distribution:")
print(df["label"].value_counts().rename({
    0: "Safe Email",
    1: "Phishing Email"
}))

print("\nSaved to:", output_path)
