# Runtime Reachability of Security Repairs in PyPI

Research data and verification artifacts for the paper by Moon Hwan Lee, RISU Institute, INCISCOS 2026.

A published security fix may leave users of a supported Python version without an eligible upgrade. This study follows repair events in PyPI, measures how long those paths remain closed, and compares release requirements with distribution file availability.

## Start here

The package contains the original reconstruction program, the archived event records, a compact collection of PyPI release metadata and the programs used to verify the reported results. Version 1.1.0 adds the frozen advisory source audit and the Mistral exclusion sensitivity. The default workflow runs offline after the Python dependencies are installed. Use Python 3.13.5 for the tested configuration.

```sh
python -m venv .venv
# macOS or Linux
source .venv/bin/activate
python -m pip install -r requirements.txt
python code/verify_integrity.py
python code/run_all.py --output results
```

On Windows, activate the environment with `.venv\Scripts\activate` in Command Prompt, or use `.venv\Scripts\python.exe` in place of `python`. Choose a new or empty output directory for each run. The verification raises an error if any reference comparison or numerical assertion fails. The input integrity check also runs automatically. Use a standard Python invocation without the `-O` flag.

The results directory contains the event and runtime tables, file checks, follow-up tables, logs, `paper_checks.json` and `case_checks.json`, together with the advisory audit in `advisory/`. See [DATA_GUIDE.md](DATA_GUIDE.md) for the fields and the connection to the paper.

## Main results

| Measure | Count |
| --- | ---: |
| Repair events | 3,705 |
| Events with at least one lost supported Python path | 52 |
| Classifier-corroborated events | 36 |
| Lost event-runtime pairs | 68 |
| Classifier-corroborated pairs | 39 |
| Corroborated pairs reaching Python EOL without observed recovery | 35 |
| Corroborated pairs reopening during support | 1 |
| Corroborated pairs closed and supported at the archive cutoff | 3 |

The later file audit covers 3,699 events. At 24 hours, 73 events show a broad additional file gap. Three meet the stricter predecessor eligibility criterion, including two TensorFlow-family events. A separate replay of the original release-level calculation agrees with all seven checked fields for 3,701 events, including every original loss event and pair.

The frozen advisory projection covers all 7,723 PYSEC records and confirms the 7,452 active records, the 1,552 requested package names and the 9,284 linked source paths. One advisory contains multiple affected entries for the same PyPI package. Excluding its archived Mistral event leaves 52 losses among 3,704 events (1.40%) and 68 lost pairs.

## Reproduction scope

The archived results date to October 5, 2026. The compact metadata collection derives from project JSON retrieved on October 30, 2026. The offline workflow recomputes the primary reported counts, the release-level replay, the distribution-file and patch audits, lifecycle follow-up, publication-time outcomes and mechanism coding. It also checks the named examples and compares row-level fingerprints with the preserved reference outputs.

The October 5 project and version-specific responses were queried during the original run. Those responses are unavailable as a complete frozen collection. The original program documents their processing, and the offline release-level replay starts from the archived event identities and candidate lists. See [REPRODUCTION_SCOPE.md](REPRODUCTION_SCOPE.md) for the distinction between a historical reconstruction and replay.

## Citation and reuse

Use the version-specific DOI assigned to the published release when citing this artifact. The source repository is https://github.com/risu-research/pypi-repair-reachability. Code and original research materials have separate license notices. See [LICENSE](LICENSE), [LICENSE-DATA.md](LICENSE-DATA.md) and [SOURCES.md](SOURCES.md).
