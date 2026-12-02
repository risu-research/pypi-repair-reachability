"""Verify additional results and the named examples in the paper."""
import argparse,csv,json,gzip,zipfile,statistics,collections
from pathlib import Path
from datetime import datetime,timedelta
from independent_raw_verification import classify,version_files
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--data',type=Path,required=True);a=p.parse_args();O=a.output;D=a.data
read=lambda f:list(csv.DictReader(f.open(newline='',encoding='utf8')))
def dt(s):return datetime.fromisoformat(s.replace('Z','+00:00'))
e=read(D/'04_FINAL_DATA/exact_repair_frontiers.csv'); c=read(D/'04_FINAL_DATA/classifier_corroborated_frontiers.csv'); b=read(O/'broad/broad_replay.csv'); pp=read(O/'patch/patch_sensitive_file_audit_3705.csv');pairs=read(O/'archived/runtime_loss_pairs_followup_68.csv'); eol=read(O/'eol/eol_adjusted_corrob_39.csv'); strict=read(O/'strict/independent_runtime_pair_states.csv');
base={ (r['package_norm'],r['group_id'],r['predecessor'],r['event_time']):r for r in e}
valid=[r for r in b if r['status']=='evaluated_current_metadata' and r['window_hours']=='0']; assert len(valid)==3699 and sum(r['original_has_loss']=='True' for r in valid)==52
missing=[sum(int(r[k])>0 for r in valid) for k in ['pred_missing_rp_files','safe_missing_rp_files']];assert missing==[1095,1068]
valid3={(r['package'],r['predecessor'],base[(r['package'],r['group_id'],r['predecessor'],r['event_time'])]['secure_release']) for r in valid}; assert sum(int(r['ambiguous_file_minor_pairs'])>0 for r in pp if (r['package'],r['predecessor'],r['secure_release']) in valid3)==106
assert collections.Counter(len(r['classifier_corroborated_lost'].split(';')) for r in c)=={1:33,2:3}
recovered=[int(float(r['reported_delay_days'])) for r in pairs if r['recovery_observed']=='1'];assert len(recovered)==5 and statistics.median(recovered)==169 and max(recovered)==317
# Exact case records and observed timestamps.
by={(r['package_norm'],r['predecessor'],r['secure_release']):r for r in e}; guard=by['guarddog','0.1.7','0.1.8']; assert guard['lost_supported_set']=='3.9' and guard['safe_candidates_at_event']=='0.1.8'; g=next(r for r in eol if r['package_norm']=='guarddog' and r['python_minor']=='3.9'); assert round(float(g['support_truncated_followup_days']))==1060
bb=next(r for r in pairs if r['package_norm']=='bbot' and r['python_minor']=='3.14'); assert bb['recovery_release']=='3.0.0' and bb['classifier_corroborated']=='1'; vy=next(r for r in pairs if r['package_norm']=='vyper' and r['python_minor']=='3.10'); assert vy['recovery_release']=='0.3.2' and vy['classifier_corroborated']=='0' and int(float(vy['reported_delay_days']))==196
expected={('pyarrow','16.1.0','3.9'),('tensorflow','2.11.0','3.7'),('tensorflow-cpu','2.11.0','3.7')};assert {(r['package'],r['predecessor'],r['python_minor']) for r in strict if r['window_hours']=='24' and r['new_strict_path_loss']=='True'}==expected
assert {(r['package'],r['predecessor'],r['python_minor']) for r in strict if r['window_hours']=='24' and r['new_possible_path_loss_rp_unknown']=='True'}=={('owlmixin','1.2.0','2.7')}
pa=by['pyarrow','16.1.0','17.0.0']; t=dt(pa['event_time']);
with zipfile.ZipFile(D/'metadata/pypi_release_records.zip') as z:
 rel=json.loads(gzip.decompress(z.read('raw_pypi_project_json/pyarrow.json.gz')))['releases']; fs=rel['17.0.0'];first=min(dt(f['upload_time_iso_8601']) for f in fs if classify([f],'3.9')=='definite'); hours=(first-t).total_seconds()/3600;assert round(hours,2)==24.19; assert classify(version_files(rel,'17.0.0',t+timedelta(hours=24)),'3.9')=='no_candidate_file';assert classify(version_files(rel,'17.0.0',first),'3.9')=='definite'
coverage=read(D/'inputs/pysec_404_package_advisory_coverage_30.csv');assert len(coverage)==30 and sum(r['package']=='lunasvg' for r in coverage)==12 and all(r['withdrawn_at_frozen_commit']=='false' for r in coverage)
print('Additional manuscript checks passed.')
(O/'case_checks.json').write_text(json.dumps({'evaluable_loss_events':52,'events_missing_predecessor_requirements':1095,'events_missing_safe_requirements':1068,'evaluable_patch_sensitive_events':106,'pyarrow_first_eligible_file_hours':hours,'guarddog_supported_followup_days':float(g['support_truncated_followup_days']),'bbot_recovery_release':bb['recovery_release'],'vyper_recovery_release':vy['recovery_release'],'reported_recovery_delays_days':sorted(recovered),'strict_24h_cases':sorted(expected),'conditional_24h_case':['owlmixin','1.2.0','2.7'],'archived_404_advisory_rows':len(coverage)},indent=2)+'\n')
