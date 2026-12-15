"""SSH Authentication Log Brute-Force Detector - backend package.

Module ownership (see docs/technical_report.md, section 15):
    parser.py, validator.py           log import and parsing
    detector.py                       mandatory rules 1-4
    innovation_engine.py              password spraying + distributed brute force
    risk_scoring.py                   explainable risk score
    analysis.py                       orchestration, investigation, Detection Lab evaluation
    storage.py                        SQLite analyst reviews
    exporter.py                       CSV / Markdown / HTML reports
"""

__version__ = "1.0.0"
