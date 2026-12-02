# Verification references

The release was tested with Python 3.13.5 and the package versions listed in `requirements.txt`. The test used an isolated virtual environment populated from the installed pinned distributions and a separate copy of the release. The offline runner disables Python socket connections during the analysis. The complete default workflow returned PASS.

`reference_hashes.json` records eight CSV fingerprints from the earlier analysis and one fingerprint of the patch evidence multiset. `expected_paper_checks.json` and `expected_case_checks.json` contain the numerical outputs of the release test. The default workflow checks all of these references. Its generated files and diagnostic logs are written outside the input data directory.

The optional advisory checkout check requires a local copy of the public advisory repository at the frozen commit. The commit and its license were verified against GitHub. The complete checkout was unavailable in the test environment, so the optional source check remains separate from the tested offline workflow.
