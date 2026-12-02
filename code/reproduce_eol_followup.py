#!/usr/bin/env python3
"""Independent, stdlib-only lifecycle-truncated follow-up analysis for INCISCOS #81.

Source data: Stage A per-pair CSV from original October 5 A5b archive.
EOL dates: Python Developer Guide (https://devguide.python.org/versions/)
The supported-lifetime window closes at 00:00 UTC on the official EOL calendar
DATE (conservative day-boundary convention). Results are descriptive endpoints,
NOT independent survival estimates, incidence estimates, or a Kaplan-Meier model.
"""
import csv
import json
import statistics
import hashlib
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

HERE = Path(__file__).resolve().parent
import argparse
p = argparse.ArgumentParser()
p.add_argument('--pairs', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
SRC = a.pairs
OUT = a.output
OUT.mkdir(parents=True, exist_ok=True)
EOL = {
  '3.5': ('2020-09-30', 'exact'),
  '3.6': ('2021-12-23', 'exact'),
  '3.7': ('2023-06-27', 'exact'),
  '3.8': ('2024-10-07', 'exact'),
  '3.9': ('2025-10-31', 'exact'),
  '3.10': ('2026-10-01', 'exact'),
  '3.11': ('2027-10-01', 'planned-month lower bound, future to snapshot'),
  '3.12': ('2028-10-01', 'planned-month lower bound, future to snapshot'),
  '3.13': ('2029-10-01', 'planned-month lower bound, future to snapshot'),
  '3.14': ('2030-10-01', 'planned-month lower bound, future to snapshot'),
}
UTC = timezone.utc

def parse(s): return datetime.fromisoformat(s.replace('Z','+00:00'))
def days(a,b): return (b-a).total_seconds()/86400

def main():
    items=list(csv.DictReader(SRC.open(encoding='utf-8',newline='')))
    assert len(items)==39
    assert sum(int(r['recovery_observed']) for r in items)==1
    assert len(set((r['package_norm'],r['group_id'],r['predecessor'],r['secure_release'],r['python_minor']) for r in items))==39
    gen={r['snapshot_proxy_utc'] for r in items}
    assert len(gen)==1 and next(iter(gen))=='2026-10-05T04:01:24.378361+00:00'
    records=[]
    for r in items:
        start=parse(r['event_time']); snapshot=parse(r['snapshot_proxy_utc'])
        eol_iso,precision=EOL[r['python_minor']]
        eol=datetime.fromisoformat(eol_iso+'T00:00:00+00:00')
        recovery=parse(r['recovery_time']) if r['recovery_time'] else None
        assert start<=snapshot and eol>=start, r
        assert (recovery is not None)==(r['recovery_observed']=='1')
        assert not recovery or (start<=recovery<=snapshot)
        end=min([snapshot,eol]+([recovery] if recovery else []))
        endpoint=('observed_recovery' if recovery and end==recovery else
                  'upstream_EOL' if end==eol else 'archive_snapshot_proxy')
        supported_days=days(start,end)
        records.append(dict(
            package_norm=r['package_norm'],group_id=r['group_id'],predecessor=r['predecessor'],secure_release=r['secure_release'],
            python_minor=r['python_minor'],event_time=r['event_time'],
            eol_cutoff_utc=eol.isoformat(),eol_date_source_precision=precision,
            archive_generation_proxy_utc=r['snapshot_proxy_utc'],
            recovery_observed_in_archive=int(r['recovery_observed']),
            recovery_time=r['recovery_time'],recovery_release=r['recovery_release'],
            potential_observation_days=round(days(start,snapshot),6),
            remaining_support_days_at_event=round(days(start,eol),6),
            support_truncated_followup_days=round(supported_days,6),
            observation_endpoint=endpoint,
            no_recovery_while_supported_by_endpoint=int(endpoint!='observed_recovery'),
            fully_observed_to_upstream_EOL=int(endpoint=='upstream_EOL'),
            caution='Censoring is descriptive; archived run generation time is proxy, not independent metadata snapshot'
        ))
    ct=Counter(x['observation_endpoint'] for x in records)
    assert ct==Counter({'upstream_EOL':35,'archive_snapshot_proxy':3,'observed_recovery':1}),ct
    assert [x['package_norm'] for x in records if x['observation_endpoint']=='observed_recovery']==['bbot']
    potential=[x['potential_observation_days'] for x in records]
    truncated=[x['support_truncated_followup_days'] for x in records]
    remaining=[x['remaining_support_days_at_event'] for x in records]
    summary={
       'input_sha256':hashlib.sha256(SRC.read_bytes()).hexdigest(),
       'pairs':len(records),'frontiers':len(set((x['package_norm'],x['group_id'],x['predecessor'],x['secure_release']) for x in records)),
       'endpoint_counts':dict(ct),
       'snapshot_no_recovery_count':sum(x['recovery_observed_in_archive']==0 for x in records),
       'potential_followup_days_median':round(statistics.median(potential),6),
       'support_truncated_followup_days_median':round(statistics.median(truncated),6),
       'support_truncated_followup_days_min':round(min(truncated),6),
       'support_truncated_followup_days_max':round(max(truncated),6),
       'supported_followup_at_least_365d':sum(d>=365 for d in truncated),
       'supported_followup_under_90d':sum(d<90 for d in truncated),
       'remaining_support_days_at_event_median':round(statistics.median(remaining),6),
       'at_event_support_under_90d':sum(d<90 for d in remaining),
       'at_event_support_over_365d':sum(d>365 for d in remaining),
       'recovery_elapsed_days':round(next(x['support_truncated_followup_days'] for x in records if x['observation_endpoint']=='observed_recovery'),6),
       'time_origin':'original frontier event_time',
       'end_of_observation':'earliest of archived recovery time, upstream EOL date, and A5b archive generation timestamp (proxy)',
       'eol_calendar_day_convention':'start of EOL day UTC; this is conservative and not known exact timestamp for ending support',
       'source':'https://devguide.python.org/versions/',
       'future_eol_month_handling':'future planned EOL months represented by their first day; all after archived snapshot; no endpoint outcome depends on this convention',
       'statistical_interpretation':'descriptive risk windows, not a survival model'
    }
    # sensitivity to end-of-day rather than start-of-day EOL date
    alt=[]; alt_endpoints=[]
    for i, r in enumerate(items):
        eol=parse(records[i]['eol_cutoff_utc'])+timedelta(days=1)
        start=parse(r['event_time']); snapshot=parse(r['snapshot_proxy_utc']); recovery=parse(r['recovery_time']) if r['recovery_time'] else None
        end=min([snapshot,eol]+([recovery] if recovery else []))
        alt.append(days(start,end));alt_endpoints.append('recovery' if recovery and end==recovery else 'EOL' if end==eol else 'snapshot')
    summary['eol_end_of_day_convention_median_days']=round(statistics.median(alt),6)
    summary['eol_end_of_day_convention_endpoint_counts']=dict(Counter(alt_endpoints))
    with (OUT/'eol_adjusted_corrob_39.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]));w.writeheader();w.writerows(records)
    (OUT/'eol_adjusted_summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps(summary,indent=2))
if __name__=='__main__': main()
