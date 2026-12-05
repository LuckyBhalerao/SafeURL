
import pandas as pd
from pathlib import Path
from urllib.parse import urlsplit

dataset_dir = Path(__file__).resolve().parent / "dataset"
df = pd.read_csv(dataset_dir / "combined_dataset.csv")

def get_path_length(url):
    parsed = urlsplit(str(url))
    return len(parsed.path)

def get_hostname(url):
    return urlsplit(str(url)).hostname or ""

df["path_length"] = df["url"].apply(get_path_length)

print("\n=== Path Length Statistics ===")
print(
    df.groupby("label")["path_length"]
    .agg(["count", "mean", "median", "min", "max"])
    .round(2)
)

print("\n=== Longest URL Paths ===")
df["hostname"] = df["url"].apply(get_hostname)

print(
    df.nlargest(5, "path_length")[
        ["label", "hostname", "path_length"]
    ].to_string(index=False)
)
