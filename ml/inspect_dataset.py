
from datasets import load_dataset

ds = load_dataset("zefang-liu/phishing-email-dataset")

df = ds["train"].to_pandas()

print("\n1. DATASET SHAPE")
print(df.shape)

print("\n2. CLASS DISTRIBUTION")
print(df["Email Type"].value_counts())

print("\n3. CLASS DISTRIBUTION (%)")
print(df["Email Type"].value_counts(normalize=True) * 100)

print("\n4. MISSING VALUES")
print(df.isnull().sum())

print("\n5. DUPLICATE EMAILS")
print(df["Email Text"].duplicated().sum())

print("\n6. SAMPLE PHISHING EMAIL")
print(df[df["Email Type"] == "Phishing Email"]["Email Text"].iloc[0])

print("\n7. SAMPLE SAFE EMAIL")
print(df[df["Email Type"] == "Safe Email"]["Email Text"].iloc[0])
