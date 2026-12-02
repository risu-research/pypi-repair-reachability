#!/usr/bin/env python3
"""Independently reconstruct file-level Python-minor path transitions from uploaded
original A5b frontiers and 1,176 saved PyPI project JSONs.
Pure *interpreter-tag* feasibility; current metadata plus historical upload cutoffs.
This intentionally separates already-infeasible predecessor environments from
newly infeasible safe-release environments, and missing RP from proven support.
"""
from pathlib import Path
from functools import lru_cache
from zipfile import ZipFile
from collections import Counter,defaultdict
from datetime import datetime,timedelta
from packaging.specifiers import SpecifierSet
from packaging.utils import parse_wheel_filename
from packaging.version import Version
import csv,gzip,json,sys,hashlib,os
HERE=Path(__file__).resolve().parent
BASE=Path(os.getenv('INCISCOS_BASE_CSV', str(HERE/'exact_repair_frontiers.csv')))
ZPATH=Path(os.getenv('INCISCOS_RAW_ZIP', str(HERE/'INCISCOS_RAW_PYPI_METADATA.zip')))
OUT=Path(os.getenv('INCISCOS_OUT_DIR', str(HERE/'recomputed')))
OUT.mkdir(parents=True,exist_ok=True)
UTC=lambda s:datetime.fromisoformat(s.replace('Z','+00:00'))
@lru_cache(maxsize=65536)
def supported(spec, minor):
    if not spec:return 'weak'
    try:
        a=SpecifierSet(spec)
        vals=[Version(minor+'.0'),Version(minor+'.999')]
        k=[v in a for v in vals]
        return 'yes' if all(k) else 'patch' if any(k) else 'no'
    except Exception:return 'invalid'
@lru_cache(maxsize=131072)
def wheel_ok(name,minor):
    try: tags=parse_wheel_filename(name)[3]
    except Exception:return False
    maj,mn=[int(x) for x in minor.split('.')]
    for tg in tags:
        p=tg.interpreter
        if p in (f'py{maj}',f'py{maj}{mn}',f'cp{maj}{mn}'):return True
        if p.startswith('cp') and tg.abi=='abi3':
            ver=p[2:]
            if ver.isdigit() and int(ver[0])==maj and int(ver[1:])<=mn:return True
    return False
def classify(files,minor):
    seen=set()
    for f in files:
        req=supported(f.get('requires_python'),minor)
        if req=='no':continue
        if req in ['invalid','patch']:
            seen.add(req)
            continue
        if f.get('packagetype')=='sdist':seen.add(req)
        elif f.get('packagetype')=='bdist_wheel' and wheel_ok(f.get('filename',''),minor):seen.add(req)
    if 'yes' in seen:return 'definite'
    if 'weak' in seen:return 'rp_unknown'
    if 'patch' in seen:return 'patch_unknown'
    if 'invalid' in seen:return 'invalid_rp'
    return 'no_candidate_file'
def version_files(releases, v, cutoff):
    return [f for f in releases.get(v,[]) if f.get('upload_time_iso_8601') and UTC(f['upload_time_iso_8601'])<=cutoff]
def write(rows,path):
    with path.open('w',newline='',encoding='utf8') as f:
        fields=list(rows[0]);w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
def main():
    with BASE.open(newline='',encoding='utf8') as f:base=list(csv.DictReader(f))
    assert len(base)==3705
    by_pkg=defaultdict(list)
    for row in base:by_pkg[row['package_norm']].append(row)
    details=[];missing=[];counts=defaultdict(Counter)
    with ZipFile(ZPATH) as archive:
        archive_names=set(archive.namelist())
        for i,(name,frontiers) in enumerate(sorted(by_pkg.items()),1):
            path='raw_pypi_project_json/'+name+'.json.gz'
            if path not in archive_names:
                missing.extend([{'package':name,'group_id':fr['group_id'],'predecessor':fr['predecessor'],'problem':'project JSON missing'} for fr in frontiers]);continue
            try:j=json.loads(gzip.decompress(archive.read(path)))
            except Exception as e:missing.extend([{'package':name,'group_id':fr['group_id'],'predecessor':fr['predecessor'],'problem':str(e)} for fr in frontiers]);continue
            rel=j['releases']
            for fr in frontiers:
                ev=UTC(fr['event_time']); safe=[s for s in fr['safe_candidates_at_event'].split(';') if s]
                if any(v not in rel for v in [fr['predecessor']]+safe):
                    missing.append({'package':name,'group_id':fr['group_id'],'predecessor':fr['predecessor'],'problem':'version missing in current PyPI JSON'});continue
                pred=version_files(rel,fr['predecessor'],ev)
                if not pred:
                    missing.append({'package':name,'group_id':fr['group_id'],'predecessor':fr['predecessor'],'problem':'predecessor files missing at event cutoff'});continue
                for h in [0,1,24]:
                    cutoff=ev+timedelta(hours=h)
                    safe_files=[f for v in safe for f in version_files(rel,v,cutoff)]
                    targets=[v for v in fr['supported_pred_set'].split(';') if v]
                    frozen_safe=set(fr['safe_union_runtime_set'].split(';'))
                    orig_lost=int(fr['lost_count'])>0
                    unblocked_nominal=[v for v in targets if v in frozen_safe]
                    for minor in unblocked_nominal:
                        pred_s=classify(pred,minor)
                        safe_s=classify(safe_files,minor)
                        details.append(dict(package=name,group_id=fr['group_id'],predecessor=fr['predecessor'],safe_versions=';'.join(safe),event_time=fr['event_time'],window_hours=h,python_minor=minor,original_frontier_loss=str(orig_lost),predecessor_file_status=pred_s,safe_file_status=safe_s,new_strict_path_loss=str(pred_s=='definite' and safe_s=='no_candidate_file'),new_possible_path_loss_rp_unknown=str(pred_s=='rp_unknown' and safe_s=='no_candidate_file'),old_predecessor_already_unavailable=str(pred_s=='no_candidate_file' and safe_s=='no_candidate_file'),safe_unknown=str(safe_s!='definite' and safe_s!='no_candidate_file'),pred_missing_rp_files=sum(not f.get('requires_python') for f in pred),safe_missing_rp_files=sum(not f.get('requires_python') for f in safe_files),safe_file_count=len(safe_files),pre_file_count=len(pred)))
                if i%300==0 and i%300==0:pass
    write(details,OUT/'independent_runtime_pair_states.csv')
    if missing:write(missing,OUT/'unresolved_source_frontiers.csv')
    windows={}
    for h in (0,1,24):
        d=[v for v in details if v['window_hours']==h]
        frontiers=set((v['package'],v['group_id'],v['predecessor'],v['event_time']) for v in d)
        strict=[v for v in d if v['new_strict_path_loss']=='True']
        unknown=[v for v in d if v['new_possible_path_loss_rp_unknown']=='True']
        prec=[v for v in d if v['old_predecessor_already_unavailable']=='True']
        summary={ 'evaluated_frontier_count_with_nonempty_nominal_safe_runtime':len(frontiers),
         'evaluated_nominal_reachable_runtime_pairs':len(d),
         'new_strict_loss_pairs':len(strict),
         'new_strict_loss_frontiers':len(set((v['package'],v['group_id'],v['predecessor'],v['event_time']) for v in strict)),
         'new_strict_loss_packages':len(set(v['package'] for v in strict)),
         'new_possible_loss_pairs_predecessor_rp_unknown':len(unknown),
         'new_possible_loss_frontiers_predecessor_rp_unknown':len(set((v['package'],v['group_id'],v['predecessor'],v['event_time']) for v in unknown)),
         'pair_has_no_paths_on_either_side':len(prec),
         'pairs_with_uncertain_safe_metadata':sum(v['safe_unknown']=='True' for v in d),
         'new_strict_cases':[{'package':v['package'],'predecessor':v['predecessor'],'python_minor':v['python_minor'],'safe_versions':v['safe_versions'],'event_time':v['event_time']} for v in strict],
         'new_possible_cases':[{'package':v['package'],'predecessor':v['predecessor'],'python_minor':v['python_minor'],'safe_versions':v['safe_versions']} for v in unknown]
        }
        windows[str(h)]=summary
    audit={'base_source_sha256':hashlib.sha256(BASE.read_bytes()).hexdigest(),'raw_zip_sha256':hashlib.sha256(ZPATH.read_bytes()).hexdigest(),'baseline_frontiers':len(base),'raw_project_json_files':len(set(x for x in archive_names if x.startswith('raw_pypi_project_json/'))),'not_evaluable_frontiers':len(missing),'unresolved_records':missing,'windows':windows}
    (OUT/'independent_raw_verification.json').write_text(json.dumps(audit,indent=2))
    print(json.dumps(audit,indent=2))
if __name__=='__main__':main()
