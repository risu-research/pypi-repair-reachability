#!/usr/bin/env python3
"""Replay the file-audit process() on frozen release records.
No HTTP requests. A missing archive entry is reported as archive_absent."""
import argparse, csv, collections, gzip, json, importlib.util
from functools import lru_cache
from pathlib import Path
from zipfile import ZipFile
p=argparse.ArgumentParser()
for k in ('--runner','--frontiers','--raw','--outdir'):p.add_argument(k,type=Path,required=True)
a=p.parse_args(); a.outdir.mkdir(parents=True,exist_ok=True)
spec=importlib.util.spec_from_file_location('preserved_file_audit',a.runner)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.version_python_check=lru_cache(maxsize=65536)(m.version_python_check)
m.tag_check=lru_cache(maxsize=131072)(m.tag_check)
rows=m.readcsv(a.frontiers)
groups=collections.defaultdict(list)
for r in rows:groups[r['package_norm']].append(r)
replayed=[]; absent=[]
with ZipFile(a.raw) as z:
    names=set(z.namelist())
    for name,events in sorted(groups.items()):
        key='raw_pypi_project_json/'+name+'.json.gz'
        if key not in names:
            absent.append({'package':name,'events':len(events)})
            for x in events:
                for h in (0,1,24):
                    replayed.append({'package':name,'group_id':x['group_id'],'predecessor':x['predecessor'],'window_hours':h,'status':'archive_absent'})
            continue
        obj=json.loads(gzip.decompress(z.read(key)))
        for x in events:
            for h in (0,1,24):replayed.append(m.process(x,obj,h))
m.writecsv(a.outdir/'broad_replay.csv',replayed)
stats={'source_events':len(rows),'source_packages':len(groups),'rows':len(replayed),'missing_archive_entries':absent,'windows':{}}
for h in (0,1,24):
    rr=[r for r in replayed if r['window_hours']==h]
    ev=[r for r in rr if r['status']=='evaluated_current_metadata']
    stats['windows'][str(h)]={'evaluated':len(ev),'unresolved':len(rr)-len(ev),'extra_no_path':sum(bool(r.get('file_level_new_no_path')) for r in ev),'extra_uncertain':sum(bool(r.get('file_level_new_uncertain')) for r in ev)}
(a.outdir/'broad_replay_summary.json').write_text(json.dumps(stats,indent=2))
print(json.dumps(stats,indent=2))
