
import pandas as pd
from pathlib import Path

file_path = Path(__file__).parent / "dataset" / "url_phish_clean.csv"

df = pd.read_csv(file_path)

print("Dataset shape:", df.shape)
print("\nColumns:", df.columns.tolist())
print("\nLabel distribution:")
print(df["label"].value_counts(dropna=False))

print("\nDuplicate URLs:", df["url"].duplicated().sum())
print("\nMissing values:")
print(df[["url", "label"]].isnull().sum())
