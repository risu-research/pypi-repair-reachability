#!/usr/bin/env python3
"""Run the archived result checks and frozen replay in a new output directory."""
import argparse, csv, hashlib, json, os, subprocess, sys, collections
from pathlib import Path
from datetime import datetime
if not __debug__: raise RuntimeError("Run without Python optimization so assertions remain active.")
ROOT=Path(__file__).resolve().parents[1]
C=ROOT/'code'; D=ROOT/'data'; F=D/'04_FINAL_DATA'; RAW=D/'metadata/pypi_release_records.zip'
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();OUT=a.output.resolve()
if OUT.exists() and any(OUT.iterdir()):p.error('Choose a new or empty output directory.')
OUT.mkdir(parents=True,exist_ok=True)
def run(name,*args,env=None):
    print('Running',name,flush=True)
    e=os.environ.copy();e.update(env or {})
    with (OUT/(name+'.log')).open('w') as log:
        subprocess.run([sys.executable,'-B',str(C/'offline_run.py'),str(C/name),*map(str,args)],cwd=OUT,env=e,stdout=log,stderr=subprocess.STDOUT,check=True)
def read(f):return list(csv.DictReader(f.open(newline='',encoding='utf8')))
def J(f):return json.loads(f.read_text())
def H(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def dt(s):return datetime.fromisoformat(s.replace('Z','+00:00'))
events=F/'exact_repair_frontiers.csv'; corrob=F/'classifier_corroborated_frontiers.csv'
run('verify_integrity.py')
run('verify_archived_events.py',D,OUT/'archived')
run('replay_original.py','--original',C/'original/job_261005_a5.py','--events',events,'--raw',RAW,'--output',OUT/'original')
run('replay_broad.py','--runner',C/'run_full_3705_filelevel_audit_online.py','--frontiers',events,'--raw',RAW,'--outdir',OUT/'broad')
run('independent_raw_verification.py',env={'INCISCOS_BASE_CSV':str(events),'INCISCOS_RAW_ZIP':str(RAW),'INCISCOS_OUT_DIR':str(OUT/'strict')})
run('patch_audit.py','--frontiers',events,'--raw',RAW,'--outdir',OUT/'patch')
run('reproduce_mechanism_coding.py','--frontiers',corrob,'--raw-json',RAW,'--output',OUT/'mechanism.csv')
run('reproduce_eol_followup.py','--pairs',OUT/'archived/corroborated_runtime_pairs_followup_39.csv','--output',OUT/'eol')
run('reproduce_publication_sensitivity.py','--events',events,'--pairs',OUT/'archived/runtime_loss_pairs_followup_68.csv','--dates',D/'inputs/publication_dates_97.tsv','--output',OUT/'publication')
run('check_cases.py','--output',OUT,'--data',D)
run('verify_affected_entries.py','--output',OUT/'advisory')
# Compare both row-level fingerprints and paper-level counts.
refs=J(ROOT/'validation/reference_hashes.json')
files={'strict_rows':OUT/'strict/independent_runtime_pair_states.csv','mechanism_rows':OUT/'mechanism.csv','broad_rows':OUT/'broad/broad_replay.csv','patch_events':OUT/'patch/patch_sensitive_file_audit_3705.csv'}
files.update({'eol_rows':OUT/'eol/eol_adjusted_corrob_39.csv','publication_pairs':OUT/'publication/publication_time_68_runtime_pairs.csv','publication_events':OUT/'publication/publication_time_52_frontiers.csv','archived_pairs':OUT/'archived/runtime_loss_pairs_followup_68.csv'})
checks={k:H(v)==refs[k] for k,v in files.items()}
patch_rows=read(OUT/'patch/patch_sensitive_file_evidence.csv')
checks['patch_evidence_multiset']=hashlib.sha256(json.dumps(sorted(json.dumps(r,sort_keys=True) for r in patch_rows),separators=(',',':')).encode()).hexdigest()==refs['patch_evidence_multiset']
assert all(checks.values()),checks
r=read(events); c=read(corrob); lost=[x for x in r if int(x['lost_count'])]; pairs=read(OUT/'archived/runtime_loss_pairs_followup_68.csv');
counts=collections.Counter(x['package_norm'] for x in lost)
headline={'events':len(r),'no_loss':len(r)-len(lost),'loss_events':len(lost),'corroborated_events':len(c),'loss_pairs':sum(int(x['lost_count']) for x in r),'corroborated_pairs':sum(len(x['classifier_corroborated_lost'].split(';')) for x in c),'empty_supported_predecessor':sum(not x['supported_pred_set'] for x in r),'packages':len({x['package_norm'] for x in r}),'loss_packages':len(counts),'corroborated_packages':len({x['package_norm'] for x in c}),'packages_by_loss_count':dict(collections.Counter(counts.values())),'losses_per_event':dict(collections.Counter(int(x['lost_count']) for x in lost))}
assert headline=={'events':3705,'no_loss':3653,'loss_events':52,'corroborated_events':36,'loss_pairs':68,'corroborated_pairs':39,'empty_supported_predecessor':19,'packages':1177,'loss_packages':48,'corroborated_packages':33,'packages_by_loss_count':{1:44,2:4},'losses_per_event':{1:41,2:7,3:3,4:1}},headline
replay=J(OUT/'original/replay_audit.json'); assert replay['counts']['all_fields_match']==3701 and not replay['differences'] and len(replay['missing'])==4 and not replay['archived_simple_formula_differences'] and replay['counts']['loss_events']==52 and replay['counts']['loss_pairs']==68
b=J(OUT/'broad/broad_replay_summary.json');s=J(OUT/'strict/independent_raw_verification.json'); patch=J(OUT/'patch/patch_sensitivity_summary.json');
file_table={str(h):{'evaluated':b['windows'][str(h)]['evaluated'],'broad':b['windows'][str(h)]['extra_no_path'],'strict':s['windows'][str(h)]['new_strict_loss_frontiers'],'conditional':s['windows'][str(h)]['new_possible_loss_frontiers_predecessor_rp_unknown']} for h in (0,1,24)}
assert file_table=={'0':{'evaluated':3699,'broad':366,'strict':215,'conditional':134},'1':{'evaluated':3699,'broad':75,'strict':3,'conditional':5},'24':{'evaluated':3699,'broad':73,'strict':3,'conditional':1}},file_table
assert s['not_evaluable_frontiers']==6
br=read(OUT/'broad/broad_replay.csv'); assert sum(x['window_hours']=='0' and x['status']=='evaluated_current_metadata' and x['original_has_loss']=='True' and bool(x['file_level_new_no_path']) for x in br)==8
end=J(OUT/'eol/eol_adjusted_summary.json'); assert end['endpoint_counts']=={'upstream_EOL':35,'archive_snapshot_proxy':3,'observed_recovery':1}
assert end['supported_followup_at_least_365d']==10 and end['at_event_support_under_90d']==14 and end['at_event_support_over_365d']==13
assert round(end['support_truncated_followup_days_median'])==171 and round(end['potential_followup_days_median'])==1024 and round(end['remaining_support_days_at_event_median'])==244
eolrows=read(OUT/'eol/eol_adjusted_corrob_39.csv'); by=collections.defaultdict(list)
for x in eolrows:by[(x['package_norm'],x['predecessor'],x['secure_release'])].append(float(x['remaining_support_days_at_event']))
assert sum(min(v)>365 for v in by.values())==10
pub=read(OUT/'publication/publication_time_68_runtime_pairs.csv'); pubtable={}
for mode in ['early','late']:
    ct=collections.Counter(x[mode+'_status'] for x in pub);closed=[x for x in pub if x[mode+'_status']=='still_closed_and_supported']; pubtable[mode]={'status':dict(ct),'events':len({(x['package_norm'],x['predecessor'],x['secure_release']) for x in closed}),'corroborated':sum(x['classifier_corroborated']=='1' for x in closed),'remaining_over_365':sum((dt(x['python_eol_utc'])-dt(x[mode+'_actionable_at_utc'])).total_seconds()>365*86400 for x in closed)}
assert pubtable['early']=={'status':{'still_closed_and_supported':45,'runtime_EOL_before_actionable_date':21,'reopened_by_actionable_date':2},'events':29,'corroborated':20,'remaining_over_365':26},pubtable
assert pubtable['late']=={'status':{'still_closed_and_supported':40,'runtime_EOL_before_actionable_date':25,'reopened_by_actionable_date':3},'events':27,'corroborated':19,'remaining_over_365':22},pubtable
assert sum(x['early_status']!=x['late_status'] for x in pub)==5
m=read(OUT/'mechanism.csv'); mechanisms=dict(collections.Counter(x['primary_mechanism'] for x in m)); assert sorted(mechanisms.values())==[1,1,1,11,22] and sum(x['floor_increase_tag']=='True' for x in m)==35
summary={'headline':headline,'file_table':file_table,'eol_endpoints':end['endpoint_counts'],'publication_table':pubtable,'mechanism_table':mechanisms,'replay_events_matched':replay['counts']['all_fields_match'],'reference_row_hashes_match':checks,'patch_audit':patch}
assert json.loads(json.dumps(summary))==J(ROOT/'validation/expected_paper_checks.json'), 'Paper results differ from the release reference.'
assert J(OUT/'case_checks.json')==J(ROOT/'validation/expected_case_checks.json'), 'Case results differ from the release reference.'
(OUT/'paper_checks.json').write_text(json.dumps(summary,indent=2)+'\n');print('PASS. Results written to',OUT)
