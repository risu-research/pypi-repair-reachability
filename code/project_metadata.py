"""Extract computational release fields from the October 30 project archive."""
import argparse, gzip, hashlib, json, zipfile
from collections import Counter
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
expected='c4892144ceb390ab789a4856ce5ecb0e249fe88cc60170f3b4950fddcd2cebea'
assert hashlib.sha256(a.source.read_bytes()).hexdigest()==expected,'Source archive fingerprint differs.'
a.output.mkdir(parents=True,exist_ok=True);fields=('requires_python','filename','packagetype','upload_time_iso_8601','upload_time');counts=Counter(); hashes={}
with zipfile.ZipFile(a.source) as src,zipfile.ZipFile(a.output/'pypi_release_records.zip','w',compression=zipfile.ZIP_STORED) as dst:
    for n in sorted(src.namelist()):
        if not n.endswith('.json.gz'):continue
        rel=json.loads(gzip.decompress(src.read(n)))['releases']; projected={}
        for v,files in rel.items():
            projected[v]=[{k:f[k] for k in fields if k in f} for f in files];counts['release_keys']+=1;counts['distribution_records']+=len(files)
        b=json.dumps({'releases':projected},ensure_ascii=False,separators=(',',':')).encode();hashes[n]=hashlib.sha256(b).hexdigest();counts['projects']+=1
        dst.writestr(zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0)),gzip.compress(b,compresslevel=6,mtime=0))
assert counts=={'projects':1176,'release_keys':142867,'distribution_records':502412}
(a.output/'projection_manifest.json').write_text(json.dumps({'source_retrieved':'2026-10-30','source_archive_sha256':expected,'fields':fields,'counts':dict(counts),'project_json_sha256':hashes},indent=2)+'\n')
print('Projection complete.',dict(counts))
