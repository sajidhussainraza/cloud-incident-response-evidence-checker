# Scoring

Each of the 14 catalog evidence types scores 0-100: coverage up to 40
(`coverage_percent` scaled), protection up to 45 (retention 0-10: 365d+ = 10,
90d+ = 8, 30d+ = 5, 7d+ = 2; immutable 15; centralized 10; time-synchronized
10), and verification freshness up to 15 (verified within 30 days = 15,
90 days = 10, 180 days = 5). The readiness score is the mean across all 14
types, so missing evidence drags the score exactly as it would drag an
investigation. Grades: A 90+, B 75+, C 60+, D 40+, F below 40. Verdicts:
READY 90+, MOSTLY READY 75+, GAPS 60+, NOT READY 40+, BLIND below 40.

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or validation errors.
