# Reproduction scope

The study uses two dated collections of evidence. On October 5, 2026, the reconstruction program queried PyPI and processed the PyPA Advisory Database. On October 30, the project JSON for 1,176 packages was collected for separate file checks and later replay. The two collections are kept distinct.

## Archived reconstruction

The original program is preserved byte for byte in `code/original/job_261005_a5.py`. Its recorded advisory commit is `057d42b490eca0a5b406dae0ab7bcc84fb5086b0`. The original output ZIP and its five members are included. They retain the event identities, selected advisory, safe candidates, runtime sets, first recoveries and classifier evidence for the corroborated cases.

The original program clones the advisory repository at the available HEAD and queries live PyPI metadata. Its main routine replaces an existing `advisory-database` directory in its working directory. Run that routine only in a separate disposable working directory if investigating current data. The historical October 5 input responses and exact dependency versions are unavailable. The offline workflow instead uses the frozen October 30 records and original event and candidate identities.

## Frozen replay

The primary replay applies the original functions for release upload times, Python requirements and the support calendar to the archived predecessor and safe candidates. Four events lack the project or release records needed for the replay. The remaining 3,701 match all seven checked fields. This includes all 52 loss events and 68 lost pairs. The primary replay retains the archived October 5 candidate selection and first recovery times. The separate advisory audit checks the original source entries and linked paths.

The file audit uses the retained release records at the event, one hour later and 24 hours later. Its 3,699 evaluable events exclude six cases with insufficient records. The broad check identifies a gap for a nominally reachable minor. The stricter check adds a compatible predecessor file with an explicit Python requirement. Conditional predecessor eligibility is counted separately.

The lifecycle and publication analyses follow the first recorded recovery of the archived lost pairs. They recompute the support-limited intervals and statuses from the recorded event, recovery, EOL and advisory dates. Mechanism coding applies the published coding rules to 36 corroborated events. It includes three individually identified boundary cases and a separate overlapping floor-increase flag.

The primary screen counts declared interpreter eligibility at two patch endpoints. The file screen adds upload times and interpreter-tag eligibility. Full dependency resolution, ABI and platform matching, installation, and execution are outside these measurements.

## Frozen advisory audit

The bundled projection retains advisory IDs, aliases, publication and withdrawal fields, PyPI package names, explicit versions and ECOSYSTEM range events from the fixed PYSEC commit. The audit checks the selected affected entries for all 3,705 archived events and the 9,284 linked source paths. It also checks the 97 publication timestamps and the 30 advisory records associated with unavailable packages.

For Mistral, the audit compares the original per-entry calculation with the union of the two affected entries. It uses the retained October 30 release history, both as collected and restricted to uploads by the October 5 result-generation time. The time-filtered comparison removes the archived 20.1.0 to 21.0.0 transition when the affected entries are combined. Excluding that event from the archived population leaves 52 loss events and 68 lost pairs. The October 30 history contains 20.2.0, released on October 20, and yields a later transition. The time-filtered history remains a projection of the October 30 records.
