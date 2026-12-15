"""Write example exports for the built-in dataset to docs/sample_reports/.

Run:  python scripts/generate_sample_reports.py

The files are produced by the same exporter functions the Reports page uses,
with the baseline configuration and no analyst reviews.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.analysis import compare_results, run_analysis  # noqa: E402
from src.config import DetectionConfig  # noqa: E402
from src.exporter import (alerts_csv, events_csv, investigation_summary_html,  # noqa: E402
                          investigation_summary_markdown, simulation_csv)
from src.parser import parse_file  # noqa: E402
from src.utils import SAMPLE_LOG  # noqa: E402

OUT = ROOT / "docs" / "sample_reports"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    parse = parse_file(SAMPLE_LOG, year=2026)
    parse.source_name = "sample_auth.log (built-in synthetic dataset)"
    base = run_analysis(parse.events, DetectionConfig())
    sensitive = run_analysis(parse.events, DetectionConfig(time_window_minutes=120))
    files = {
        "alerts.csv": alerts_csv(base),
        "auth_events.csv": events_csv(parse.events),
        "investigation_summary.html": investigation_summary_html(base, parse),
        "investigation_summary.md": investigation_summary_markdown(base, parse),
        "lab_comparison.csv": simulation_csv(compare_results(base, sensitive)),
    }
    for name, text in files.items():
        (OUT / name).write_text(text, encoding="utf-8", newline="")
        print("wrote", OUT / name)


if __name__ == "__main__":
    main()
