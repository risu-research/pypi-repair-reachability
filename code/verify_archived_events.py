#!/usr/bin/env python3
"""Recompute archived A5b Stage A diagnostics. Python 3 stdlib only.
Usage: python code/verify_archived_events.py data results/archived
No network access; consumes final 2026-10-05 CSVs and job-261005-a5b-results.zip.
"""
import csv, io, json, sys, zipfile, hashlib, statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

root = Path(sys.argv[1]); out = Path(sys.argv[2]); out.mkdir(parents=True,exist_ok=True)
data = root/'04_FINAL_DATA'
def rows(p):
    with open(p, newline='',encoding='utf-8-sig') as f: return list(csv.DictReader(f))
allrows=rows(data/'exact_repair_frontiers.csv'); lossrows=rows(data/'operational_stranding_frontiers.csv'); corrobs=rows(data/'classifier_corroborated_frontiers.csv')
with zipfile.ZipFile(data/'job-261005-a5b-results.zip') as z:
    summ=json.loads(z.read('summary.json'))
    fetch=json.loads(z.read('fetch_errors.json'))
    consistency={fn: hashlib.sha256((data/fn).read_bytes()).hexdigest()==hashlib.sha256(z.read(fn)).hexdigest() for fn in ['exact_repair_frontiers.csv','operational_stranding_frontiers.csv','classifier_corroborated_frontiers.csv']}
assert all(consistency.values()), consistency
assert len(allrows)==summ['unique_exact_repair_frontiers']==3705
assert len(lossrows)==summ['operational_stranding_frontiers']==52
assert len(corrobs)==summ['classifier_corroborated_frontiers']==36
assert all(x=='404' for x in fetch.values()) and len(fetch)==summ['pypi_fetch_errors']==19
assert len({(r['package_norm'],r['predecessor'],r['secure_release']) for r in allrows}) == len(allrows)
assert len({(r['package_norm'],r['predecessor'],r['secure_release']) for r in lossrows}) == len(lossrows)
key=lambda x:(x['package_norm'],x['predecessor'],x['secure_release'])
d_all={key(x):x for x in allrows}; d_loss={key(x):x for x in lossrows}; d_c={key(x):x for x in corrobs}
assert set(d_c).issubset(d_loss) and set(d_loss).issubset(d_all)
assert all(r['has_operational_stranding']=='True' and int(r['lost_count'])>0 for r in lossrows)
assert all((int(r['lost_count'])>0)==(key(r) in d_loss) for r in allrows)
assert sum(int(r['lost_count']) for r in lossrows)==summ['lost_runtime_pairs']==68
assert all(int(r['lost_count'])==len(r['lost_supported_set'].split(';')) for r in lossrows)
assert all(set(filter(None,r['classifier_corroborated_lost'].split(';'))) <= set(r['lost_supported_set'].split(';')) for r in corrobs)
assert sum(len(r['classifier_corroborated_lost'].split(';')) for r in corrobs)==39

def dt(t):return datetime.fromisoformat(t.replace('Z','+00:00'))
snapshot=dt(summ['generated_at'])
assert all(dt(r['event_time'])<=snapshot for r in allrows)

pkg_all=Counter(r['package_norm'] for r in allrows)
pkg_loss=Counter(r['package_norm'] for r in lossrows)
pkg_c=Counter(r['package_norm'] for r in corrobs)
assert len(pkg_all)==1177 and len(pkg_loss)==48 and len(pkg_c)==33
empties=[r for r in allrows if not r['supported_pred_set'].strip()]
assert len(empties)==19 and all(key(r) not in d_loss for r in empties)

def write_csv(filename, fieldnames, records):
    with (out/filename).open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fieldnames,extrasaction='ignore');w.writeheader();w.writerows(records)

pkg_records=[]
for pkg,n in pkg_all.most_common():
    pkg_records.append(dict(package_norm=pkg, frontier_count=n, lost_frontier_count=pkg_loss[pkg], corroborated_frontier_count=pkg_c[pkg], any_runtime_loss=int(pkg_loss[pkg]>0), any_corroborated_loss=int(pkg_c[pkg]>0)))
write_csv('package_concentration_all_1177.csv',list(pkg_records[0]),pkg_records)

top10=sorted(pkg_all.items(), key=lambda item: (-item[1],item[0]))[:10]
top10_losses=sum(pkg_loss[x] for x,n in top10)
assert sum(n for x,n in top10)==621 and top10_losses==4
write_csv('top10_frontier_volume.csv',list(pkg_records[0]),[next(r for r in pkg_records if r['package_norm']==x) for x,n in top10])

write_csv('empty_supported_predecessors_19.csv', ['package_norm','group_id','predecessor','secure_release','event_time','pred_runtime_set','supported_pred_set','lost_supported_set','lost_count'], empties)

write_csv('fetch_errors_19_404.csv',['package_norm','recorded_response'],[{'package_norm':k,'recorded_response':v} for k,v in sorted(fetch.items())])

recovered=[]; pairs=[]
for r in lossrows:
    rec=json.loads(r['recovery'])
    for py in r['lost_supported_set'].split(';'):
        obj=rec.get(py,{})
        assert py in rec, (r['package_norm'],py)
        recovery_time=obj.get('time')
        event=dt(r['event_time']); followup=(snapshot-event).total_seconds()/86400
        observed=(dt(recovery_time)-event).total_seconds()/86400 if recovery_time else followup
        assert observed >= 0
        if recovery_time: recovered.append((r['package_norm'],py))
        pairs.append(dict(package_norm=r['package_norm'],group_id=r['group_id'],predecessor=r['predecessor'],secure_release=r['secure_release'],python_minor=py,event_time=r['event_time'],snapshot_proxy_utc=summ['generated_at'],potential_followup_days=round(followup,4),recovery_observed=int(bool(recovery_time)),recovery_time=recovery_time or '',recovery_release=obj.get('release') or '',time_to_recovery_or_snapshot_days=round(observed,4),reported_delay_days=obj.get('delay_days') if obj.get('delay_days') is not None else '',classifier_corroborated=int(key(r) in d_c and py in d_c[key(r)]['classifier_corroborated_lost'].split(';')),eol_censor_applied='no',followup_basis='archive_generation_time_proxy'))
assert len(pairs)==68 and len(recovered)==5
assert sum(x['classifier_corroborated'] for x in pairs)==39
assert sum(x['classifier_corroborated'] and x['recovery_observed'] for x in pairs)==1
write_csv('runtime_loss_pairs_followup_68.csv',list(pairs[0]),pairs)
corrob_pairs=[x for x in pairs if x['classifier_corroborated']]
write_csv('corroborated_runtime_pairs_followup_39.csv',list(pairs[0]),corrob_pairs)


def stat(v):
    v=sorted(v)
    return {'n':len(v), 'min_days':round(v[0],2), 'median_days':round(statistics.median(v),2),'max_days':round(v[-1],2), 'under_90d':sum(x<90 for x in v),'under_365d':sum(x<365 for x in v),'at_least_365d':sum(x>=365 for x in v),'at_least_730d':sum(x>=730 for x in v)}
cp=[x for x in corrob_pairs if not x['recovery_observed']]
closed=[x for x in pairs if not x['recovery_observed']]
results={
 'source_files_identical_to_archived_a5b_zip':consistency,
 'source_advisory_commit':summ['advisory_database_commit'],
 'snapshot_proxy_generated_at_utc':summ['generated_at'],
 'source_runtime_admissibility_scope':'Stable repair events under PEP 440, declared Python requirements and upstream support at the event date.',
 'frontiers_all':len(allrows),'frontiers_with_nonempty_supported_predecessor':len(allrows)-len(empties),
 'frontiers_empty_supported_predecessor':len(empties),
 'frontiers_lost':len(lossrows),'frontiers_preserved_including_vacuous':len(allrows)-len(lossrows),
 'frontier_loss_rate':len(lossrows)/len(allrows),
 'frontier_loss_rate_excluding_empty_supported_predecessor':len(lossrows)/(len(allrows)-len(empties)),
 'distinct_packages_with_reconstructed_frontier':len(pkg_all),'distinct_packages_with_runtime_loss':len(pkg_loss),
 'distinct_packages_with_classifier_corroborated_loss':len(pkg_c),
 'package_any_loss_share_in_reconstructed_population':len(pkg_loss)/len(pkg_all),
 'top10_packages_by_frontier_volume': [{'package':x,'frontiers':n,'lost_frontiers':pkg_loss[x]} for x,n in top10],
 'top10_frontiers':sum(n for x,n in top10),'top10_loss_frontiers':top10_losses,
 'top10_tie_note':'At rank 10, apache-superset and tensorflow-cpu each have 32 frontiers; alphabetic tie-break selects apache-superset (2 losses). An alternative choice yields 2 losses in top 10; all 11 packages >=32 have 653 frontiers and 4 losses.',
 'crob_frontiers':len(corrobs), 'all_runtime_loss_pairs':len(pairs), 'all_recovered_pairs':sum(x['recovery_observed'] for x in pairs),
 'corroborated_runtime_loss_pairs':len(corrob_pairs), 'corroborated_recovered_pairs':sum(x['recovery_observed'] for x in corrob_pairs),
 'loss_followup_potential_days_all_pairs':stat([x['potential_followup_days'] for x in pairs]),
 'loss_followup_potential_days_corrob_pairs':stat([x['potential_followup_days'] for x in corrob_pairs]),
 'unrecovered_snapshot_followup_days_all_pairs':stat([x['potential_followup_days'] for x in closed]),
 'unrecovered_snapshot_followup_days_corrob_pairs':stat([x['potential_followup_days'] for x in cp]),
 'corroborated_less_than_90days_pairs':[{'package':x['package_norm'],'python':x['python_minor'],'followup_days':x['potential_followup_days']} for x in corrob_pairs if x['potential_followup_days']<90],
 '404_packages':len(fetch),'404_status_values':dict(Counter(fetch.values())),
 '404_advisory_coverage_input':'data/inputs/pysec_404_package_advisory_coverage_30.csv',
 'original_patch_sensitive_minor_evaluations':None,
 'original_missing_requirement_count':None,
 'observation_scope':'This diagnostic uses the archive generation time as the observation endpoint. Separate file and lifecycle checks apply their own recorded inputs and time bounds.'
}
(out/'stage_a_verified_results.json').write_text(json.dumps(results,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
print(json.dumps(results,indent=2,ensure_ascii=False))
