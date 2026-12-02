#!/usr/bin/env python3
"""Project the frozen PYSEC archive to fields used in the advisory audit."""
import argparse, gzip, hashlib, json, re, zipfile
from pathlib import Path
import yaml
COMMIT = '057d42b490eca0a5b406dae0ab7bcc84fb5086b0'
SOURCE_SHA256 = '536af6fc5c3a0e5a3a9767c404f067462c56b44fe8441f9eeb444adde441fc7f'
def project(archive):
    records = {}
    with zipfile.ZipFile(archive) as z:
        assert z.comment.decode() == COMMIT and z.testzip() is None
        for name in sorted(z.namelist()):
            path = name.split('/', 1)[-1]
            if not re.fullmatch(r'vulns/.*/PYSEC-.*\.yaml', path):
                continue
            obj = yaml.load(z.read(name), Loader=yaml.CSafeLoader)
            record = {k: obj[k] for k in ('id', 'aliases', 'published', 'withdrawn') if k in obj}
            affected = []
            for entry in obj.get('affected') or []:
                pkg = entry.get('package') or {}
                if pkg.get('ecosystem') != 'PyPI' or not pkg.get('name'):
                    continue
                a = {'package': {k: pkg[k] for k in ('ecosystem', 'name')}}
                if 'versions' in entry:
                    a['versions'] = entry['versions']
                a['ranges'] = [{'type': r['type'], 'events': r.get('events') or []}
                               for r in entry.get('ranges') or [] if r.get('type') == 'ECOSYSTEM']
                affected.append(a)
            record['affected'] = affected
            assert path not in records
            records[path] = record
    assert len(records) == 7723
    return {'commit': COMMIT, 'records': records}
def canonical(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(',', ':'), default=str)+'\n').encode('utf8')
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--advisories', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    args = p.parse_args()
    data = canonical(project(args.advisories))
    args.output.write_bytes(gzip.compress(data, compresslevel=9, mtime=0))
    print('Projected JSON SHA-256:', hashlib.sha256(data).hexdigest())
    print('Source archive SHA-256:', hashlib.sha256(args.advisories.read_bytes()).hexdigest())
if __name__ == '__main__':
    main()
