"""Write the seed dataset to ../sample_logs/seed_logs.jsonl (one JSON object per line).

Run from backend/:  python -m app.export_sample
"""
import json
from pathlib import Path

from .repository import repo

OUT = Path(__file__).resolve().parents[2] / "sample_logs" / "seed_logs.jsonl"


def main() -> None:
    OUT.parent.mkdir(exist_ok=True)
    with OUT.open("w", encoding="utf-8") as f:
        for log in repo.logs:
            f.write(json.dumps(log.model_dump(mode="json")) + "\n")
    print(f"Wrote {len(repo.logs)} logs to {OUT}")


if __name__ == "__main__":
    main()
