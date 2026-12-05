
import pandas as pd
from pathlib import Path

# Locate the dataset folder
dataset_dir = Path(__file__).resolve().parent / "dataset"

# Read the Tranco domain list
file_path = dataset_dir / "top-1m.csv"
df = pd.read_csv(file_path, header=None, names=["rank", "domain"])

# Clean domain names
df["domain"] = df["domain"].astype(str).str.strip().str.lower()
df = df.dropna(subset=["domain"])
df = df.drop_duplicates(subset=["domain"])

# Keep a manageable sample for the first experiment
df = df.head(50000)

# Create full URL examples
df["url"] = "https://" + df["domain"]

# Label 0 means candidate legitimate URL
df["label"] = 0

# Save the prepared data
output_path = dataset_dir / "legitimate_candidates.csv"
df[["url", "label"]].to_csv(output_path, index=False)

print("Candidate domains prepared:", len(df))
print("Saved to:", output_path)
print(df[["url", "label"]].head())
