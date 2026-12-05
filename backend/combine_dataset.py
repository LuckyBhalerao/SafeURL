
import pandas as pd
from pathlib import Path

dataset_dir = Path(__file__).resolve().parent / "dataset"

# Load both datasets
phishing = pd.read_csv(dataset_dir / "phishing_clean.csv")
legitimate = pd.read_csv(dataset_dir / "legitimate_candidates.csv")

# Keep only the required columns
phishing = phishing[["url", "label"]]
legitimate = legitimate[["url", "label"]]

# Combine and shuffle
df = pd.concat([phishing, legitimate], ignore_index=True)
df = df.drop_duplicates(subset=["url"])
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

# Save combined dataset
output_path = dataset_dir / "combined_dataset.csv"
df.to_csv(output_path, index=False)

print("Combined dataset shape:", df.shape)
print("\nLabel distribution:")
print(df["label"].value_counts())
print("\nSample rows:")
print(df.head())
print("\nSaved to:", output_path)
