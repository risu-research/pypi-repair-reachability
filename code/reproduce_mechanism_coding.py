#!/usr/bin/env python3
"""Reproduce the 36-frontier mechanism audit against archived A5b rows and PyPI release-file JSON.

Uses primary A5b 36-case frontiers and archived Oct 30, 2026 PyPI project JSON.
Does not replace original A5b reconstruction or infer maintainer motivations.
"""
import argparse,csv,gzip,io,json,zipfile
from collections import Counter
from pathlib import Path
from packaging.version import Version

FIELDS=['case','package','predecessor','secure_release','lost_supported_set','classifier_corroborated_lost',
        'predecessor_requires_python','secure_requires_python','leading_component_changed',
        'explicit_lower_floor_increase','primary_mechanism','floor_increase_tag',
        'safe_candidates_at_event','source_advisories','coding_note']
LABELS={'floor':'Within-series floor exclusion',
        'leading':'Leading-component change with floor exclusion',
        'backport':'No contemporaneous stable backport',
        'upper':'Upper-bound-caused runtime loss',
        'mixed':'Both floor- and ceiling-caused loss'}

def file_spec(data, version):
    files=data['releases'].get(version, [])
    if not files: raise ValueError(f'No retained distribution for release {version}')
    specs={f.get('requires_python') for f in files}
    if len(specs)>1: raise ValueError(f'Inconsistent file Requires-Python across {version}: {specs}')
    return next(iter(specs))

def floor_from_spec(s):
    if not s:return None
    from packaging.specifiers import SpecifierSet
    # Use allowed first Python minor in the study's runtime universe to handle ~= and exclusions.
    from packaging.version import Version
    ss=SpecifierSet(s)
    for maj in [2,3]:
        for minor in range(0,18):
            if Version(f'{maj}.{minor}.0') in ss and Version(f'{maj}.{minor}.999') in ss:
                return (maj,minor)
    return None

def make_rows(frontiers,raw):
    out=[]
    for i,r in enumerate(frontiers,1):
        pkg=r['package_norm']
        release_json=json.loads(gzip.decompress(raw.read(f'raw_pypi_project_json/{pkg}.json.gz')))
        pre_spec=file_spec(release_json,r['predecessor'])
        safe_spec=file_spec(release_json,r['secure_release'])
        pre_floor=floor_from_spec(pre_spec)
        safe_floor=floor_from_spec(safe_spec)
        floor_inc = bool(pre_floor is not None and safe_floor is not None and safe_floor>pre_floor)
        leading=Version(r['predecessor']).release[0]!=Version(r['secure_release']).release[0]
        # Priority order is based on which kind of boundary explains the lost runtime.
        # These three specifically documented frontier types are unambiguous from
        # the 36 final frontier rows: Vyper loses 3.6 and 3.10; BBOT loses 3.14;
        # Ironic has no same-branch stable safe backport among event-time candidates.
        key=(pkg,r['predecessor'],r['secure_release'])
        if key==('vyper','0.2.16','0.3.0'):
            category='mixed';note='Lost Python 3.6 below new floor and Python 3.10 above new ceiling.'
        elif key==('bbot','2.8.4','2.8.5'):
            category='upper';note='Lost Python 3.14 exceeds repair-release ceiling; floor also rises from 3.9 to 3.10.'
        elif key==('ironic','37.0.0','38.0.0'):
            assert r['matched_fixed']=='37.0.1' and not release_json['releases'].get('37.0.1')
            assert r['safe_candidates_at_event']=='38.0.0'
            category='backport';note='PYSEC fixed boundary 37.0.1 has no retained stable distribution; first available safe release is 38.0.0, with >=3.11 floor.'
        elif leading:
            category='leading';note='Leading version component changes; this does not assert SemVer major semantics.'
        else:
            category='floor';note='Lower-end supported runtime excluded without change in leading version component.'
        if pkg=='selenium':
            assert pre_spec is None
            note+=' Vulnerable predecessor has no explicit Requires-Python; its admitted runtime set is from A5b.'
        out.append({'case':i,'package':r['package'],'predecessor':r['predecessor'],
            'secure_release':r['secure_release'],'lost_supported_set':r['lost_supported_set'],
            'classifier_corroborated_lost':r['classifier_corroborated_lost'],
            'predecessor_requires_python':pre_spec or '(unspecified)',
            'secure_requires_python':safe_spec or '(unspecified)',
            'leading_component_changed':str(leading),'explicit_lower_floor_increase':str(floor_inc),
            'primary_mechanism':LABELS[category], 'floor_increase_tag':str(floor_inc),
            'safe_candidates_at_event':r['safe_candidates_at_event'],
            'source_advisories':r['group_ids'],'coding_note':note})
    return out

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--frontiers',required=True,help='Canonical classifier_corroborated_frontiers.csv (A5b)')
    ap.add_argument('--raw-json',required=True,help='INCISCOS_RAW_PYPI_METADATA.zip (Oct 30 snapshot)')
    ap.add_argument('--output',required=True,help='Destination 36-row audit CSV')
    args=ap.parse_args()
    frontiers=list(csv.DictReader(open(args.frontiers,encoding='utf-8-sig')))
    assert len(frontiers)==36
    assert len({(r['package_norm'],r['predecessor'],r['secure_release']) for r in frontiers})==36
    with zipfile.ZipFile(args.raw_json) as raw: rows=make_rows(frontiers,raw)
    counts=Counter(r['primary_mechanism'] for r in rows)
    tagcount=sum(r['floor_increase_tag']=='True' for r in rows)
    assert counts=={LABELS['floor']:22,LABELS['leading']:11,LABELS['backport']:1,LABELS['upper']:1,LABELS['mixed']:1},counts
    assert tagcount==35,tagcount
    assert sum('Python 3.14' in r['coding_note'] for r in rows)==1
    Path(args.output).parent.mkdir(parents=True,exist_ok=True)
    with open(args.output,'w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)
    print('AUDIT_OK',len(rows),'primary',dict(sorted(counts.items())),'explicit_floor_increases',tagcount)

if __name__=='__main__': main()
