#!/usr/bin/env python3
"""Full PyPI *file-level* sensitivity audit of all 3,705 archived INCISCOS frontiers.

IMPORTANT: THIS SCRIPT REQUIRES NETWORK. The present ChatGPT sandbox cannot query
1,177 live PyPI JSON endpoints directly; DO NOT represent this as already executed.
Run on an Internet-enabled machine or CI and preserve the output directory.

  python run_full_3705_filelevel_audit_online.py exact_repair_frontiers.csv output/

Dependencies: pip install requests packaging
Cache JSON files are gzip-compressed for auditability; rerunning resumes unfinished
fetches. File upload timestamps are used as historical cutoffs, but current PyPI
JSON cannot reconstruct deleted files, historical yanking, or old metadata edits.
The original PYSEC safe candidate lists remain fixed in sensitivity windows.
"""
from __future__ import annotations
import argparse, collections, csv, datetime as dt, gzip, hashlib, json, os, re, sys, time
from pathlib import Path
from typing import Any
import requests
from packaging.specifiers import SpecifierSet
from packaging.utils import parse_wheel_filename
from packaging.version import Version

UTC=dt.timezone.utc

def instant(s):return dt.datetime.fromisoformat(str(s).replace('Z','+00:00'))
def readcsv(path):
    with open(path,newline='',encoding='utf8') as f:return list(csv.DictReader(f))
def writecsv(path,rows):
    if not rows:return
    names=list(dict.fromkeys(k for r in rows for k in r))
    with open(path,'w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=names);w.writeheader();w.writerows(rows)

def version_python_check(spec,minor):
    if spec in ('',None):return 'metadata_missing'
    try:
        s=SpecifierSet(spec)
        lo,hi=Version(minor+'.0'),Version(minor+'.999')
        a,b=(lo in s),(hi in s)
        return 'allowed' if a and b else 'incompatible' if not a and not b else 'patch_sensitive'
    except Exception:return 'invalid_requires_python'

def tag_check(fn,minor):
    try:tags=parse_wheel_filename(fn)[3]
    except Exception:return 'invalid_wheel_name'
    major,n=map(int,minor.split('.'))
    for tag in tags:
        p=tag.interpreter
        if p in (f'py{major}',f'py{major}{n}',f'cp{major}{n}'):
            return 'possible'
        m=re.fullmatch(r'cp(\d)(\d+)',p)
        if m and int(m.group(1))==major and tag.abi=='abi3' and int(m.group(2))<=n:return 'possible'
    return 'incompatible'

def file_possible(f,minor):
    r=version_python_check(f.get('requires_python'),minor)
    if r not in ('allowed','metadata_missing'):return r
    fmt=f.get('packagetype')
    if fmt=='sdist':return 'strong' if r=='allowed' else 'weak_missing_rp'
    if fmt=='bdist_wheel':
        t=tag_check(f.get('filename',''),minor)
        return ('strong' if r=='allowed' else 'weak_missing_rp') if t=='possible' else 'wheel_tag_blocked'
    return 'unknown_distribution_type'

def fetch_project(p,folder,session,retries,delay):
    path=folder/(p+'.json.gz')
    if path.exists():
        try:
            with gzip.open(path,'rt',encoding='utf8') as f:j=json.load(f)
            if j.get('releases') is not None:return j,'cached',hashlib.sha256(path.read_bytes()).hexdigest()
        except Exception:path.rename(path.with_suffix('.corrupted.gz'))
    url='https://pypi.org/pypi/'+p+'/json'
    last='unknown'
    for k in range(retries):
        try:
            resp=session.get(url,timeout=55)
            if resp.status_code==404:return None,'HTTP_404',None
            resp.raise_for_status()
            j=resp.json()
            if not isinstance(j.get('releases'),dict):raise ValueError('releases absent')
            payload=json.dumps(j,ensure_ascii=False,separators=(',',':')).encode('utf8')
            with gzip.open(path,'wb') as f:f.write(payload)
            return j,'downloaded',hashlib.sha256(payload).hexdigest()
        except (requests.RequestException,ValueError) as e:
            last=str(e);time.sleep(min(15,(k+1)*2))
    return None,last,None

def files_at(releases,version,cutoff):
    out=[]
    for f in releases.get(version,[]):
        try:
            if instant(f['upload_time_iso_8601'])<=cutoff:out.append(f)
        except (KeyError,ValueError):continue
    return out

def eval_paths(files,targets):
    status={}
    for v in targets:
        statuses=[file_possible(f,v) for f in files]
        if 'strong' in statuses:s='strong_file_path'
        elif 'weak_missing_rp' in statuses:s='metadata_weak_path'
        elif 'patch_sensitive' in statuses:s='patch_sensitive'
        elif any(t in ('invalid_requires_python','invalid_wheel_name','unknown_distribution_type') for t in statuses):s='unresolved_file_metadata'
        else:s='no_file_path'
        status[v]=s
    return status

def process(frontier,project,window_hours):
    t=instant(frontier['event_time']); cutoff=t+dt.timedelta(hours=window_hours)
    rel=project['releases']; safe=frontier['safe_candidates_at_event'].split(';')
    pred=files_at(rel,frontier['predecessor'],t)
    safe_files=[f for v in safe for f in files_at(rel,v,cutoff)]
    targets=[x for x in frontier['supported_pred_set'].split(';') if x]
    status=eval_paths(safe_files,targets)
    pred_status=eval_paths(pred,targets)
    release_missing=[v for v in [frontier['predecessor']]+safe if v not in rel]
    frozen_safe_original=set(filter(None,frontier['safe_union_runtime_set'].split(';')))
    nominal_nonloss=[v for v in targets if v in frozen_safe_original]
    newly_unreachable_strong=[v for v in nominal_nonloss if status[v]=='no_file_path']
    newly_uncertain=[v for v in nominal_nonloss if status[v] in ('metadata_weak_path','patch_sensitive','unresolved_file_metadata')]
    return dict(package=frontier['package_norm'],group_id=frontier['group_id'],predecessor=frontier['predecessor'],
        event_time=frontier['event_time'],window_hours=window_hours,original_has_loss=int(frontier['lost_count'])>0,
        original_lost=frontier['lost_supported_set'],supported_pred=frontier['supported_pred_set'],
        initial_safe_releases=frontier['safe_candidates_at_event'],current_pypi_missing_version_keys=';'.join(release_missing),
        predecessor_files_at_event=len(pred),pred_missing_rp_files=sum(not f.get('requires_python') for f in pred),
        safe_files_at_window=len(safe_files),safe_missing_rp_files=sum(not f.get('requires_python') for f in safe_files),
        safe_sdist_count=sum(f.get('packagetype')=='sdist' for f in safe_files),
        safe_wheel_count=sum(f.get('packagetype')=='bdist_wheel' for f in safe_files),
        available_strong=';'.join(v for v,s in status.items() if s=='strong_file_path'),
        available_weak_missing_rp=';'.join(v for v,s in status.items() if s=='metadata_weak_path'),
        file_level_new_no_path=';'.join(newly_unreachable_strong),
        file_level_new_uncertain=';'.join(newly_uncertain),
        file_blocked=';'.join(v for v,s in status.items() if s=='no_file_path'),
        patch_sensitive=';'.join(v for v,s in status.items() if s=='patch_sensitive'),
        predecessor_no_file_path=';'.join(v for v,s in pred_status.items() if s=='no_file_path'),
        status='not_evaluable_no_current_release_files' if release_missing or (not pred and frontier['predecessor']) else 'evaluated_current_metadata')

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('frontiers_csv');ap.add_argument('output_dir');ap.add_argument('--sleep',type=float,default=.10)
    ap.add_argument('--retries',type=int,default=3);ap.add_argument('--limit-packages',type=int);ap.add_argument('--only-packages',help='Comma-separated package names for isolated offline cache testing')
    args=ap.parse_args()
    dest=Path(args.output_dir);dest.mkdir(parents=True,exist_ok=True)
    src=readcsv(args.frontiers_csv);assert len(src)==3705,(len(src),'Expected frozen A5b dataset')
    names=sorted({r['package_norm'] for r in src})
    if args.only_packages:names=[n for n in names if n in set(args.only_packages.split(','))]
    if args.limit_packages:names=names[:args.limit_packages]
    bypkg=collections.defaultdict(list)
    for r in src:bypkg[r['package_norm']].append(r)
    session=requests.Session();session.headers['User-Agent']='INCISCOS-2026-runtime-reachability-filelevel-audit/1.0 (contact via paper author)'
    raw=dest/'raw_pypi_project_json';raw.mkdir(exist_ok=True)
    fetched,failed,rows={},[],[]
    for i,name in enumerate(names,1):
        proj,state,hashvalue=fetch_project(name,raw,session,args.retries,args.sleep)
        fetched[name]={'state':state,'sha256':hashvalue}
        if proj is None:
            failed.append({'package':name,'reason':state,'affected_frontiers':len(bypkg[name])})
            for x in bypkg[name]:
                for h in (0,1,24):rows.append({'package':name,'group_id':x['group_id'],'predecessor':x['predecessor'],'window_hours':h,'status':'project_fetch_failed','reason':state})
        else:
            for x in bypkg[name]:
                for h in (0,1,24):rows.append(process(x,proj,h))
        if i%25==0:print(f'finished {i}/{len(names)} packages',flush=True)
        time.sleep(args.sleep)
    writecsv(dest/'frontier_file_sensitivity_0h_1h_24h.csv',rows)
    writecsv(dest/'fetch_failures.csv',failed)
    clean0=[r for r in rows if r.get('window_hours')==0 and r.get('status')=='evaluated_current_metadata']
    uncertain0=[r for r in rows if r.get('window_hours')==0 and r.get('status')!='evaluated_current_metadata']
    # Do not equate missing versions from current PyPI with impossibility at an older date.
    cleannew=[r for r in clean0 if r.get('file_level_new_no_path')]
    cleanuncertain=[r for r in clean0 if r.get('file_level_new_uncertain')]
    stats={
        'historical_baseline_frontiers':len(src),'historical_baseline_packages':len({r['package_norm'] for r in src}),
        'historical_baseline_loss_frontiers':sum(int(r['lost_count'])>0 for r in src),
        'queried_projects':len(names),'fetched_projects':len(names)-len(failed),
        'failed_projects':len(failed),'frontiers_evaluated_at_0h':len(clean0),
        'frontiers_unresolved_at_0h':len(uncertain0),'frontiers_with_new_restricted_tag_path_at_0h':len(cleannew),
        'frontiers_with_new_missing_rp_uncertainty_at_0h':len(cleanuncertain),
        'all_population_evaluated':len(names)==1177 and len(clean0)==3705,
        'interpretation':'Current project JSON filtered to historic upload times; not full historic archive. The results are file-level interpreter feasibility, not install success. Missing Requires-Python gives unknown support; use strict/permissive sensitivity comparisons, not a certification claim.',
        'advisory_scope':'Original frozen safe release candidate lists; no new GHSA sources.',
        'retrieved_at_utc':dt.datetime.now(UTC).isoformat(),'source_csv_sha256':hashlib.sha256(Path(args.frontiers_csv).read_bytes()).hexdigest(),
    }
    (dest/'audit_summary.json').write_text(json.dumps(stats,indent=2,ensure_ascii=False))
    (dest/'fetched_project_manifest.json').write_text(json.dumps(fetched,indent=2))
    print(json.dumps(stats,indent=2))
if __name__=='__main__':main()
