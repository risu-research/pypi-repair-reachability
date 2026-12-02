"""Check release file and projected metadata fingerprints."""
from pathlib import Path
import hashlib,json,gzip,zipfile
R=Path(__file__).resolve().parents[1]
for line in (R/'SHA256SUMS.txt').read_text().splitlines():
    h,n=line.split('  ',1); assert hashlib.sha256((R/n).read_bytes()).hexdigest()==h,n
M=json.loads((R/'data/metadata/projection_manifest.json').read_text()); total=0; releases=0
with zipfile.ZipFile(R/'data/metadata/pypi_release_records.zip') as z:
    assert len(z.namelist())==len(set(z.namelist()))==1176
    assert set(z.namelist())==set(M['project_json_sha256'])
    for n in z.namelist():
        b=gzip.decompress(z.read(n));assert hashlib.sha256(b).hexdigest()==M['project_json_sha256'][n],n
        j=json.loads(b);assert set(j)=={'releases'}
        for v,files in j['releases'].items():
            releases+=1
            for f in files:assert set(f)<=set(M['fields'])
            total+=len(files)
assert total==M['counts']['distribution_records']==502412
assert releases==M['counts']['release_keys']==142867
print('PASS. Release files and 1,176 projected project records verified.')
