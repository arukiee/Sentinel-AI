
import pandas as pd

df = pd.read_csv("ml/data/cleaned_emails.csv")

print("\n1. DATASET SHAPE")
print(df.shape)

print("\n2. COLUMN NAMES")
print(df.columns.tolist())

print("\n3. MISSING VALUES")
print(df.isnull().sum())

print("\n4. DUPLICATE EMAILS")
print(df.duplicated(subset=["Email Text"]).sum())

print("\n5. LABEL DISTRIBUTION")
print(df["label"].value_counts())

print("\n6. SAMPLE SAFE EMAIL")
print(df[df["label"] == 0]["Email Text"].iloc[0][:500])

print("\n7. SAMPLE PHISHING EMAIL")
print(df[df["label"] == 1]["Email Text"].iloc[0][:500])
