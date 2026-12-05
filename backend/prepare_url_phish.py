
import pandas as pd
from pathlib import Path

dataset_dir = Path(__file__).resolve().parent / "dataset"
input_path = dataset_dir / "url_phish.csv"
output_path = dataset_dir / "url_phish_clean.csv"

# Load dataset
df = pd.read_csv(input_path)

# Keep only URL and label
df = df[["url", "label"]].copy()

# Clean URL values
df["url"] = df["url"].astype("string").str.strip()
df = df.dropna(subset=["url", "label"])
df = df[df["url"] != ""]

# Ensure labels are binary integers
df["label"] = pd.to_numeric(df["label"], errors="coerce")
df = df.dropna(subset=["label"])
df = df[df["label"].isin([0, 1])]
df["label"] = df["label"].astype(int)

# Remove duplicate URLs
df["url_key"] = df["url"].str.lower()
df = df.drop_duplicates(subset=["url_key"])
df = df.drop(columns=["url_key"])

# Save cleaned dataset
df.to_csv(output_path, index=False)

print("Cleaned dataset shape:", df.shape)
print("\nLabel distribution:")
print(df["label"].value_counts().sort_index())
print("\nDuplicate URLs remaining:", df["url"].str.lower().duplicated().sum())
print("\nSaved to:", output_path)
