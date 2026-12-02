# Reproduction scope

The study uses two dated collections of evidence. On October 5, 2026, the reconstruction program queried PyPI and processed the PyPA Advisory Database. On October 30, the project JSON for 1,176 packages was collected for separate file checks and later replay. The two collections are kept distinct.

## Archived reconstruction

The original program is preserved byte for byte in `code/original/job_261005_a5.py`. Its recorded advisory commit is `057d42b490eca0a5b406dae0ab7bcc84fb5086b0`. The original output ZIP and its five members are included. They retain the event identities, selected advisory, safe candidates, runtime sets, first recoveries and classifier evidence for the corroborated cases.

The original program clones the advisory repository at the available HEAD and queries live PyPI metadata. Its main routine replaces an existing `advisory-database` directory in its working directory. Run that routine only in a separate disposable working directory if investigating current data. The historical October 5 input responses and exact dependency versions are unavailable. The offline workflow instead uses the frozen October 30 records and original event and candidate identities.

## Frozen replay

The primary replay applies the original functions for release upload times, Python requirements and the support calendar to the archived predecessor and safe candidates. Four events lack the project or release records needed for the replay. The remaining 3,701 match all seven checked fields. This includes all 52 loss events and 68 lost pairs. Advisory ranges, candidate selection and first recovery times remain the archived October 5 values.

The file audit uses the retained release records at the event, one hour later and 24 hours later. Its 3,699 evaluable events exclude six cases with insufficient records. The broad check identifies a gap for a nominally reachable minor. The stricter check adds a compatible predecessor file with an explicit Python requirement. Conditional predecessor eligibility is counted separately.

The lifecycle and publication analyses follow the first recorded recovery of the archived lost pairs. They recompute the support-limited intervals and statuses from the recorded event, recovery, EOL and advisory dates. Mechanism coding applies the published coding rules to 36 corroborated events. It includes three individually identified boundary cases and a separate overlapping floor-increase flag.

The primary screen counts declared interpreter eligibility at two patch endpoints. The file screen adds upload times and interpreter-tag eligibility. Full dependency resolution, ABI and platform matching, installation, and execution are outside these measurements.
