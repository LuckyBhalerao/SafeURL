
import pandas as pd
from pathlib import Path

# Locate the input CSV
backend_dir = Path(__file__).resolve().parent
input_file = backend_dir / "dataset" / "verified_online.csv"

# Store cleaned output in the backend dataset folder
output_file = backend_dir / "dataset" / "phishing_clean.csv"

# Load the data
df = pd.read_csv(input_file)

# Keep only verified, online records with a URL
df = df[
    (df["verified"] == "yes") &
    (df["online"] == "yes") &
    (df["url"].notna())
].copy()

# Remove exact duplicate URLs
df["url"] = df["url"].astype(str).str.strip()
df = df[df["url"] != ""]
df = df.drop_duplicates(subset=["url"])

# Assign phishing label
df["label"] = 1

# Keep only the columns we need
df = df[["url", "label"]]

# Save the cleaned data
df.to_csv(output_file, index=False)

print("Cleaned phishing records:", len(df))
print("Label counts:")
print(df["label"].value_counts())
print("Saved to:", output_file)
print("\nFirst five rows:")
print(df.head())
