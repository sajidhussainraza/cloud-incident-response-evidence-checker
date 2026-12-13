# Lab guide

1. Export or hand-declare your evidence inventory from your log platform
   (one row per catalog type). Be honest about coverage percent per
   account/region - partial coverage is the most common real gap.
2. Run the checker and sort work by severity: missing critical evidence
   first, then immutability/retention, then freshness and ownership.
3. For each source, prove collection: generate a known event in a lab
   account and time how long it takes to appear, searchable, in the central
   store. Record that date as `last_verified_days_ago` and repeat monthly.
4. Re-run in CI on the inventory file with `--fail-below 75` so evidence
   regressions fail the pipeline instead of surprising responders.

All shipped samples are synthetic. Only assess systems and data you own or have permission to assess.
