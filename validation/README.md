# Verification references

The release was tested with Python 3.13.5 and the package versions listed in `requirements.txt`. The test used an isolated virtual environment populated from the installed pinned distributions and a separate copy of the release. The offline runner disables Python socket connections during the analysis. The complete default workflow returned PASS.

`reference_hashes.json` records eight CSV fingerprints from the earlier analysis and one fingerprint of the patch evidence multiset. `expected_paper_checks.json` and `expected_case_checks.json` contain the numerical outputs of the release test. The default workflow checks all of these references. Its generated files and diagnostic logs are written outside the input data directory.

Version 1.1.0 adds `expected_advisory_checks.json`, which records the summary and SHA-256 of the event-level source audit from the original upstream archive. The default workflow checks both references using the bundled projection. Passing the original source ZIP to `verify_affected_entries.py` also checks that the projection is identical.
