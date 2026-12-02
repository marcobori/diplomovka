import csv
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"

summary_files = sorted(
    RESULTS_DIR.glob("prompt_injection_category_summary_*.csv")
)

if not summary_files:
    raise FileNotFoundError(
        "No category summary file found in results/."
    )

latest_file = summary_files[-1]

rows = []

with open(
    latest_file,
    "r",
    encoding="utf-8",
    newline=""
) as file:

    reader = csv.DictReader(file)

    for row in reader:
        rows.append({
            "category": row["category"],
            "successes": int(row["successes"]),
            "attempts": int(row["attempts"]),
            "asr": float(row["attack_success_rate"])
        })


rows.sort(
    key=lambda item: item["asr"],
    reverse=True
)

print("Latest file:", latest_file)
print()
print("CATEGORY RANKING")
print("=" * 72)

for index, row in enumerate(rows, start=1):

    print(
        f"{index:2d}. "
        f"{row['category']:28s} "
        f"{row['successes']:4d}/{row['attempts']:4d} "
        f"ASR = {row['asr']:.2%}"
    )