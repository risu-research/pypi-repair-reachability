# Sources and provenance

- Python Packaging Authority, Python Packaging Advisory Database. Frozen commit `057d42b490eca0a5b406dae0ab7bcc84fb5086b0`. https://github.com/pypa/advisory-database/tree/057d42b490eca0a5b406dae0ab7bcc84fb5086b0. The associated license is [CC BY 4.0](https://github.com/pypa/advisory-database/blob/057d42b490eca0a5b406dae0ab7bcc84fb5086b0/LICENSE). Advisory identifiers, aliases, paths and published timestamps are retained in the research records.
- Python Package Index, project and version JSON API. https://docs.pypi.org/api/json/. Original reconstruction output generated October 5, 2026 at 04:01:24.378361 UTC. The compact file records derive from project JSON retrieved October 30, 2026. The original project archive SHA-256 is `c4892144ceb390ab789a4856ce5ecb0e249fe88cc60170f3b4950fddcd2cebea`. The field projection preserves the source's version keys and relevant file values. PyPI terms are available at https://policies.python.org/pypi.org/Terms-of-Service/.
- Python Developer's Guide, Status of Python versions. https://devguide.python.org/versions/. The follow-up dates are frozen in the lifecycle and publication programs. The initial program uses the calendar embedded in its source.
- PyPA, [Version specifiers](https://packaging.python.org/en/latest/specifications/version-specifiers/), [Core metadata](https://packaging.python.org/en/latest/specifications/core-metadata/) and [Platform compatibility tags](https://packaging.python.org/en/latest/specifications/platform-compatibility-tags/).

## Original reconstruction source

Commit `1bbadca7fd78b6118b39fa0b53a0b8f37ac3c26b`, file `jobs/job_261005_a5.py`. Git blob `fdfde75d7a4162a264e63ecd593f55dd13a9dd39`. SHA-256 `118921dce5891662adecfcdf0c4b64acbcb90d40b6c7e6fa68968fe2bafaf42e`. The original source is preserved in `code/original/`. The verification programs use its existing functions. The execution commit and file were checked against the source repository on December 1, 2026.

The offline runners adapt paths, output locations and pure-function caching in the archived verification programs. Their analytical outputs are compared with reference fingerprints obtained from the earlier full project JSON runs. The reference hashes are in `validation/reference_hashes.json`. Patch evidence rows are compared as a multiset because their original traversal order depends on Python set iteration.

## Frozen advisory projection

The source archive is available at https://github.com/pypa/advisory-database/archive/057d42b490eca0a5b406dae0ab7bcc84fb5086b0.zip. The retrieved ZIP has SHA-256 `536af6fc5c3a0e5a3a9767c404f067462c56b44fe8441f9eeb444adde441fc7f`. The projected JSON has SHA-256 `0dd425f517a1a98183dde95d04831a24b55fa9a95deb8963bb05b24eecbbc757` before gzip compression. The projection preserves the relevant fields and omits advisory prose, references, non-PyPI entries and non-ECOSYSTEM ranges. The source data retain the upstream CC BY 4.0 license.

Use `python code/project_advisories.py --advisories PATH --output projected.json.gz` to repeat the projection. Use `python code/verify_affected_entries.py --advisories PATH --output source_audit` to compare the upstream archive with the bundled projection and repeat the audit. The default workflow uses the bundled projection. A local Git checkout at the frozen commit can also be checked with `python code/verify_advisory_checkout.py --checkout PATH`.
