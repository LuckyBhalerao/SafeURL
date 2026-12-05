
import pandas as pd
from pathlib import Path

file_path = Path(__file__).resolve().parent / "dataset" / "verified_online.csv"
df = pd.read_csv(file_path)

print("Dataset shape:", df.shape)
print("\nMissing values:")
print(df.isnull().sum())

print("\nVerification status:")
print(df["verified"].value_counts(dropna=False))

print("\nOnline status:")
print(df["online"].value_counts(dropna=False))

print("\nTop 10 targets:")
print(df["target"].value_counts().head(10))

print("\nDuplicate URLs:", df["url"].duplicated().sum())
# Inspect Tranco files
dataset_dir = Path(__file__).resolve().parent / "dataset"

for filename in ["top-1m.csv", "tranco_8PX5V.csv"]:
    file_path = dataset_dir / filename

    print(f"\n--- {filename} ---")

    with open(file_path, "r", encoding="utf-8-sig", errors="replace") as file:
        for _ in range(5):
            line = file.readline()
            if not line:
                break
            print(line.strip())