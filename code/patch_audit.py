#!/usr/bin/env python3
"""Independent bounded distribution-file patch-sensitivity audit of A5b frontier releases.
This DOES NOT recover per-release decisions of the historical A5b implementation.
"""
import csv,gzip,json,collections,zipfile,argparse
from datetime import datetime,timezone
from pathlib import Path
from packaging.specifiers import SpecifierSet
from packaging.version import Version

argp=argparse.ArgumentParser(description='Independent patch-sensitive file-level audit')
argp.add_argument('--frontiers',type=Path,required=True,help='A5b exact_repair_frontiers.csv')
argp.add_argument('--raw',type=Path,required=True,help='INCISCOS_RAW_PYPI_METADATA.zip (1176 package JSON)')
argp.add_argument('--outdir',type=Path,default=Path('.'),help='directory for audit outputs')
args=argp.parse_args()
D=args.outdir.resolve();D.mkdir(parents=True,exist_ok=True)
IN=args.frontiers;RAW=args.raw
PY_START={"2.7":"2010-07-03", "3.0":"2008-12-03","3.1":"2009-06-27","3.2":"2011-02-20","3.3":"2012-09-29","3.4":"2014-03-16","3.5":"2015-09-13","3.6":"2016-12-23","3.7":"2018-06-27","3.8":"2019-10-14","3.9":"2020-10-05","3.10":"2021-10-04","3.11":"2022-10-24","3.12":"2023-10-02","3.13":"2024-10-07","3.14":"2025-10-07","3.15":"2026-10-09"}
cache={}
z=zipfile.ZipFile(RAW)
keys=set(z.namelist())
frontiers=[]
file_details=[]
error_specs=collections.Counter()
all_file_ids=set()
release_level=set()
for row in csv.DictReader(open(IN,encoding='utf-8')):
    package=row['package_norm']
    path=f'raw_pypi_project_json/{package}.json.gz'
    if path not in keys:
        # possible use package name instead of normalized
        path=f'raw_pypi_project_json/{row["package"]}.json.gz'
    if path not in keys:
        frontiers.append({'package':package,'predecessor':row['predecessor'],'secure_release':row['secure_release'],'status':'project-metadata-unavailable','files_tested':0,'ambiguous_file_minor_pairs':0,'ambiguous_distinct_minors':0,'ambiguous_distinct_release_versions':0})
        continue
    if path not in cache:
        cache[path]=json.loads(gzip.decompress(z.read(path)))['releases']
    releases=cache[path]
    event_time=datetime.fromisoformat(row['event_time'].replace('Z','+00:00'))
    relnames={row['predecessor']} | set(row['safe_candidates_at_event'].split(';'))
    involved=set()
    file_count=0
    n_missing=0
    missing_versions=0
    for release in relnames:
        infos=releases.get(release,[])
        if not infos: missing_versions+=1
        for rec in infos:
            stamp=rec.get('upload_time_iso_8601') or rec.get('upload_time')
            try:
                t=datetime.fromisoformat(stamp.replace('Z','+00:00'))
                if t.tzinfo is None: t=t.replace(tzinfo=timezone.utc)
                if t > event_time: continue
            except (ValueError,TypeError,AttributeError):
                continue
            file_count+=1
            spec=rec.get('requires_python')
            if not spec: n_missing+=1; continue
            try: sp=SpecifierSet(spec)
            except Exception:
                error_specs[spec]+=1
                continue
            for minor,first in PY_START.items():
                if datetime.fromisoformat(first).replace(tzinfo=timezone.utc)>event_time:continue
                lo=sp.contains(minor+'.0',prereleases=False)
                hi=sp.contains(minor+'.999',prereleases=False)
                if lo!=hi:
                    key=(release,minor)
                    involved.add(key)
                    fid=(package,release,rec.get('filename'),minor)
                    all_file_ids.add(fid)
                    release_level.add((package,release,minor))
                    file_details.append({'package':package,'predecessor':row['predecessor'],'secure_release':row['secure_release'],'release':release,'file':rec.get('filename'),'minor':minor,'requires_python':spec,'lo':lo,'hi':hi,'event_time':row['event_time']})
    frontiers.append({'package':package,'predecessor':row['predecessor'],'secure_release':row['secure_release'],'status':'rechecked','files_tested':file_count,'missing_versions':missing_versions,'ambiguous_file_minor_pairs':len(involved),'ambiguous_distinct_minors':len(set(m for _,m in involved)),'ambiguous_distinct_release_versions':len(set(rel for rel,_ in involved))})
with open(D/'patch_sensitive_file_audit_3705.csv','w',newline='',encoding='utf-8') as f:
 writer=csv.DictWriter(f,fieldnames=['package','predecessor','secure_release','status','files_tested','missing_versions','ambiguous_file_minor_pairs','ambiguous_distinct_minors','ambiguous_distinct_release_versions'],extrasaction='ignore');writer.writeheader();writer.writerows(frontiers)
with open(D/'patch_sensitive_file_evidence.csv','w',newline='',encoding='utf-8') as f:
 writer=csv.DictWriter(f,fieldnames=list(file_details[0]) if file_details else ['package']);writer.writeheader();writer.writerows(file_details)
summary={'original_frontiers':len(frontiers),'original_3705_frontiers_with_ambiguous_file_minors':sum(int(r['ambiguous_file_minor_pairs'])>0 for r in frontiers),'frontiers_with_available_metadata':sum(r['status']=='rechecked' for r in frontiers),'frontiers_with_no_project_metadata':sum(r['status']!='rechecked' for r in frontiers),'frontiers_with_missing_release_records':sum(r.get('missing_versions',0)>0 for r in frontiers),'distinct_ambiguous_file_minor_tuples':len(all_file_ids),'distinct_ambiguous_project_release_minor_tuples':len(release_level),'file_minor_instances_across_frontiers':len(file_details),'specifier_parse_errors':error_specs,'notice':'File-level proxy for potential patch-sensitive minors based on available current release-file record at A5b event times; original A5b excluded-count is not logged. Not identical to original release-level patch-sensitive exclusions.'}
(D/'patch_sensitivity_summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2,default=dict),encoding='utf8')
print(json.dumps(summary,indent=2,default=dict))
