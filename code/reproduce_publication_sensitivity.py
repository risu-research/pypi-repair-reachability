#!/usr/bin/env python3
"""Publication-date robustness for the 52 original loss frontiers only.

Uses original PYSEC published fields from exact frozen PyPA Advisory DB commit,
original A5b frontier/pair files and independent CPython EOL lookup.
This is NOT a rerun of all 3705 frontiers and NOT a historical visibility reconstruction.
"""
import csv,io,zipfile,json,statistics,collections,hashlib
from datetime import datetime,timezone
from pathlib import Path
import argparse
p=argparse.ArgumentParser()
p.add_argument('--events',type=Path,required=True)
p.add_argument('--pairs',type=Path,required=True)
p.add_argument('--dates',type=Path,required=True)
p.add_argument('--output',type=Path,required=True)
a=p.parse_args(); ROOT=a.output; ROOT.mkdir(parents=True,exist_ok=True); PAIRS=a.pairs
EOL={'3.5':'2020-09-30','3.6':'2021-12-23','3.7':'2023-06-27','3.8':'2024-10-07','3.9':'2025-10-31','3.10':'2026-10-01','3.11':'2027-10-01','3.12':'2028-10-01','3.13':'2029-10-01','3.14':'2030-10-01'}
def dt(s):return datetime.fromisoformat(s.replace('Z','+00:00'))
def norm_py(s):return '3.'+str(int(round((float(s)-3)*100))) if False else str(s) # read original via csv preserves 3.10
pub={}
for line in a.dates.read_text().splitlines():
    key,when=line.split('\t');p,i=key.split('/');path=f'vulns/{p}/PYSEC-{i}.yaml'; assert path not in pub;pub[path]=dt(when)
assert len(pub)==97
frontiers=list(csv.DictReader(a.events.open(newline='',encoding='utf-8')))
assert len(frontiers)==3705
loss=[r for r in frontiers if int(r['lost_count'])>0]
assert len(loss)==52
pairs=list(csv.DictReader(PAIRS.open(newline='',encoding='utf-8')))
assert len(pairs)==68
assert len([p for p in pairs if int(p['classifier_corroborated'])])==39
bykey={(r['package_norm'],r['group_id'],r['predecessor'],r['secure_release']):r for r in loss}
assert len(bykey)==52
records=[]
for r in pairs:
    key=(r['package_norm'],r['group_id'],r['predecessor'],r['secure_release'])
    f=bykey[key]
    paths=json.loads(f['source_paths']);assert set(paths)<=set(pub),set(paths)-set(pub)
    dates=sorted(pub[p] for p in paths)
    first,last=dates[0],dates[-1]
    event=dt(r['event_time']);snapshot=dt(r['snapshot_proxy_utc']);assert last<=snapshot
    py=r['python_minor'];assert py in EOL,(py,r)
    eol=dt(EOL[py]+'T00:00:00+00:00')
    recover=dt(r['recovery_time']) if r['recovery_time'] else None
    d={k:r[k] for k in ['package_norm','group_id','predecessor','secure_release','python_minor','event_time','recovery_observed','recovery_time','classifier_corroborated']}
    d['advisory_paths']=';'.join(paths)
    d['advisory_count']=len(paths)
    d['first_pub_utc']=first.isoformat();d['last_pub_utc']=last.isoformat()
    d['event_to_first_pub_days']=round((first-event).total_seconds()/86400,3)
    d['event_to_last_pub_days']=round((last-event).total_seconds()/86400,3)
    d['python_eol_utc']=eol.isoformat()
    for mode,published in [('early',first),('late',last)]:
        action=max(event,published)
        if action>=eol:status='runtime_EOL_before_actionable_date'
        elif recover is not None and recover<=action:status='reopened_by_actionable_date'
        else:status='still_closed_and_supported'
        d[f'{mode}_publication_precedes_first_fix']=int(published<event)
        d[f'{mode}_actionable_at_utc']=action.isoformat()
        d[f'{mode}_status']=status
        d[f'{mode}_action_after_event_days']=round((action-event).total_seconds()/86400,3)
    records.append(d)
assert len(records)==68
for mode in ['early','late']:
 print(mode,'all68',dict(collections.Counter(x[f'{mode}_status'] for x in records)))
 print(mode,'corrob39',dict(collections.Counter(x[f'{mode}_status'] for x in records if x['classifier_corroborated']=='1')))
 print(mode,'published_before_event',sum(x[f'{mode}_publication_precedes_first_fix'] for x in records))
 print(mode,'frontiers_any_still_closed_supported',len({(x['package_norm'],x['group_id'],x['predecessor'],x['secure_release']) for x in records if x[f'{mode}_status']=='still_closed_and_supported'}))
 print(mode,'frontiers_without_any_supported_loss',len(bykey)-len({(x['package_norm'],x['group_id'],x['predecessor'],x['secure_release']) for x in records if x[f'{mode}_status']=='still_closed_and_supported'}))
print('interval ambiguities',sum(x['early_status']!=x['late_status'] for x in records))
print('frontier counts publications after',len({(x['package_norm'],x['group_id'],x['predecessor'],x['secure_release']) for x in records if x['event_to_first_pub_days']>0}))
print('delays',statistics.median(x['event_to_first_pub_days'] for x in records))
print('top cases still',[(x['package_norm'],x['python_minor'],x['event_to_first_pub_days'],x['early_status'],x['late_status']) for x in records if x['early_status']=='still_closed_and_supported'])
cols=list(records[0]);with_file=ROOT/'publication_time_68_runtime_pairs.csv'
with with_file.open('w',newline='',encoding='utf-8') as f:
 w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows(records)
frontout=[]
for key,r in bykey.items():
 subset=[x for x in records if (x['package_norm'],x['group_id'],x['predecessor'],x['secure_release'])==key]
 assert sum(x['python_minor'] in r['lost_supported_set'].split(';') for x in subset)==len(subset)
 x=subset[0]
 frontout.append(dict(package_norm=r['package_norm'],group_id=r['group_id'],event_time=r['event_time'],advisory_count=x['advisory_count'],first_pub_utc=x['first_pub_utc'],last_pub_utc=x['last_pub_utc'],original_lost_runtimes=r['lost_supported_set'],early_still_closed_supported=';'.join(y['python_minor'] for y in subset if y['early_status']=='still_closed_and_supported'),late_still_closed_supported=';'.join(y['python_minor'] for y in subset if y['late_status']=='still_closed_and_supported'),early_statuses=';'.join(y['python_minor']+':'+y['early_status'] for y in subset),late_statuses=';'.join(y['python_minor']+':'+y['late_status'] for y in subset)))
assert len(frontout)==52
with (ROOT/'publication_time_52_frontiers.csv').open('w',newline='',encoding='utf-8') as f:
 w=csv.DictWriter(f,fieldnames=list(frontout[0]));w.writeheader();w.writerows(frontout)
summary={
 'source_original_population':3705,'source_original_loss_frontiers':52,'source_original_loss_runtime_pairs':68,'source_advisories_retrieved':len(pub),
 'git_commit':'057d42b490eca0a5b406dae0ab7bcc84fb5086b0',
 'pub_outcomes':{mode:{'all_runtime_pairs':dict(collections.Counter(x[f'{mode}_status'] for x in records)),'corroborated_runtime_pairs':dict(collections.Counter(x[f'{mode}_status'] for x in records if x['classifier_corroborated']=='1')),'frontiers_still_closed_supported':len({(x['package_norm'],x['group_id'],x['predecessor'],x['secure_release']) for x in records if x[f'{mode}_status']=='still_closed_and_supported'})} for mode in ['early','late']},
 'pub_before_first_safe_upload_all_pairs':{mode:sum(x[f'{mode}_publication_precedes_first_fix'] for x in records) for mode in ['early','late']},
 'ambiguous_pair_outcomes_between_earliest_latest':sum(x['early_status']!=x['late_status'] for x in records),
 'semantics':'Only original 52 loss frontiers; in a grouped frontier use earliest/latest published across its original PYSEC source_paths; actionable time=max(frontier event time, advisory published); original repair recovery time from A5b; stop at CPython EOL. No direct visibility test for current advisory versions, no recomputation of 3653 no-loss frontiers.',
 'input_hashes':{'archived_event_csv':hashlib.sha256(a.events.read_bytes()).hexdigest(),'pairs68_csv':hashlib.sha256(PAIRS.read_bytes()).hexdigest(),'published_fields97':hashlib.sha256(a.dates.read_bytes()).hexdigest()}
}
(ROOT/'publication_time_summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n')
print(json.dumps(summary,indent=2))
