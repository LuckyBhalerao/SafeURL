
import pandas as pd
from pathlib import Path

dataset_dir = Path(__file__).resolve().parent / "dataset"
file_path = dataset_dir / "url_phish.csv"

# Read the dataset
df = pd.read_csv(file_path)

print("Dataset shape:", df.shape)

print("\nColumn names:")
print(df.columns.tolist())

print("\nFirst 5 rows:")
print(df.head().to_string())

print("\nMissing values:")
print(df.isnull().sum())

print("\nUnique values per column:")
for column in df.columns:
    print(f"{column}: {df[column].nunique()}")

print("\nPossible label distributions:")
for column in df.columns:
    if df[column].nunique() <= 10:
        print(f"\n{column}:")
        print(df[column].value_counts(dropna=False).head(10))
