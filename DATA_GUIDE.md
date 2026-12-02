# Data guide

## Input files

| Path | Contents |
| --- | --- |
| `data/04_FINAL_DATA/exact_repair_frontiers.csv` | 3,705 archived repair events |
| `data/04_FINAL_DATA/operational_stranding_frontiers.csv` | 52 events with a lost supported runtime |
| `data/04_FINAL_DATA/classifier_corroborated_frontiers.csv` | 36 events with additional classifier evidence |
| `data/04_FINAL_DATA/job-261005-a5b-results.zip` | Original five-file result archive |
| `data/04_FINAL_DATA/summary.json` | Recorded collection counts and generation time |
| `data/04_FINAL_DATA/fetch_errors.json` | 19 recorded PyPI HTTP 404 responses |
| `data/metadata/pypi_release_records.zip` | Compact October 30 release records for 1,176 projects |
| `data/metadata/projection_manifest.json` | Source archive fingerprint, field selection and per-project fingerprints |
| `data/inputs/publication_dates_97.tsv` | Publication timestamps of the associated PYSEC records |
| `data/inputs/pysec_404_package_advisory_coverage_30.csv` | Archived advisory coverage for packages with recorded HTTP 404 responses |
| `data/inputs/population_counts.json` | Recorded initial advisory and transition counts |

The archived CSV names use the term frontier. In the paper, each row is a repair event. The four-part event key is `package_norm`, `predecessor`, `secure_release`, and `event_time`. Within this archive the three-part key without time is also unique. Add `python_minor` for an event-runtime pair.

## Event columns

| Column or group | Meaning |
| --- | --- |
| `package`, `package_norm` | Package spelling in the advisory and normalized package name |
| `group_id`, `aliases`, `source_path` | Selected advisory, its aliases and YAML path |
| `group_ids`, `all_aliases`, `source_paths` | All associated advisory identifiers, aliases and paths after grouping |
| `matched_fixed` | Explicit fixed boundaries between predecessor and successor |
| `predecessor`, `secure_release` | Adjacent stable affected and unaffected release versions in PEP 440 order |
| `predecessor_upload`, `secure_upload`, `event_time` | Earliest upload times for the two releases and their later timestamp |
| `pred_runtime_set`, `supported_pred_set` | Predecessor-admitted minors and their upstream-supported subset |
| `safe_candidates_at_event`, `safe_union_runtime_set` | Recorded safe candidates and union of admitted minors |
| `lost_supported_set`, `lost_count` | Lost supported minors and their count |
| `recovery` | JSON map from lost minor to first recorded later safe release, time and integer day delay |
| `has_operational_stranding` | Whether the loss set is nonempty |
| `pred_classifier_minors`, `classifier_corroborated_lost`, `classifier_corroborated` | Additional predecessor classifier evidence in the 36-row file |

Runtime sets and candidate lists use semicolons as field separators. Empty strings represent empty sets. JSON fields retain the original representations. Python minor values such as `3.10` must be read as strings. All event timestamps use UTC. The primary calendar includes the recorded EOL day. The lifecycle follow-up uses the start of the EOL day in UTC.

## Compact release metadata

Each ZIP member is a gzip-compressed JSON object under `raw_pypi_project_json/`. Its sole top-level key is `releases`. Release keys retain the original version strings and order. The distribution lists retain record order, including empty lists. Each file record contains the available values of `requires_python`, `filename`, `packagetype`, `upload_time_iso_8601` and `upload_time`. Absent fields remain absent and null values remain null. These fields are sufficient for all included replay programs. The source collection also contained descriptive and contact fields that are outside the computational inputs. `code/project_metadata.py` repeats the field projection when supplied with the original October 30 archive. The compact records included here are sufficient for the offline workflow.

## Outputs and paper crosswalk

| Paper result | Generated output |
| --- | --- |
| Table I and package concentration | `archived/stage_a_verified_results.json`, `archived/package_concentration_all_1177.csv`, `paper_checks.json` |
| Release-level replay in Section III | `original/replay_audit.json` |
| Table II, broad file gaps | `broad/broad_replay.csv`, `broad/broad_replay_summary.json` |
| Table II, strict and conditional file gaps | `strict/independent_runtime_pair_states.csv`, `strict/independent_raw_verification.json` |
| Patch endpoint comparison | `patch/patch_sensitive_file_audit_3705.csv`, `patch/patch_sensitive_file_evidence.csv` |
| Table III and remaining support | `eol/eol_adjusted_corrob_39.csv`, `eol/eol_adjusted_summary.json` |
| Table IV | `publication/publication_time_68_runtime_pairs.csv`, `publication/publication_time_52_frontiers.csv` |
| Table V | `mechanism.csv` |
| Named examples and missing-requirement counts | `case_checks.json` |

`paper_checks.json` compares the generated result counts with the paper and checks reference CSV fingerprints. `case_checks.json` includes the exact PyArrow upload interval, GuardDog follow-up, BBOT and Vyper recovery releases, the strict 24-hour cases, missing requirement counts and recovery delays. `population_counts.json` preserves the initial collection counts, including 7,723 raw advisory records and 271 withdrawn records. Those counts were recorded at collection and are distinct from the recomputed event counts.

In the strict file output, `definite` denotes a matching file with a compatible explicit requirement. `rp_unknown`, `patch_unknown` and `invalid_rp` identify unresolved eligibility conditions. `no_candidate_file` indicates an absence of candidates passing the defined file screen. The broad output uses its original labels and records unavailable project or release records separately. The projected metadata archive has its own hash, so summary JSON that embeds the input archive hash differs from the raw-input version even when the analytical rows agree.

## Advisory source audit

`data/inputs/pysec_projection.json.gz` contains a JSON object with the frozen commit and a `records` map keyed by original YAML path. Each record retains the advisory ID, aliases, publication and withdrawal fields where present, and a list of PyPI affected entries. Each entry retains package ecosystem and name, explicit affected versions where present, and ECOSYSTEM range events. `code/project_advisories.py` repeats the projection from the public source archive.

`advisory/summary.json` records source counts, matching paths, the paired Mistral reconstruction and the exclusion sensitivity in Section VII. `advisory/archived_source_audit.json` has one record per archived event with matching affected-entry indices, candidates and recoveries affected under the selected advisory's combined entries, and the archived loss set. Indices start at zero.
