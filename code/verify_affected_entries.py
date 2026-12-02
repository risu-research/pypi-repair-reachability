#!/usr/bin/env python3
"""Check the frozen PYSEC source and the within-advisory affected-entry sensitivity."""
import argparse, pathlib, zipfile, hashlib, os, csv, io, json, types, gzip
from project_advisories import COMMIT, SOURCE_SHA256, project, canonical
ROOT=pathlib.Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--advisories', type=pathlib.Path, help='Optional original upstream ZIP for an exact projection comparison')
p.add_argument('--output', required=True, type=pathlib.Path)
args=p.parse_args()
w=args.output.resolve()
if w.exists() and any(w.iterdir()): p.error('Choose a new or empty output directory.')
w.mkdir(parents=True,exist_ok=True)
projection=gzip.decompress((ROOT/'data/inputs/pysec_projection.json.gz').read_bytes())
assert hashlib.sha256(projection).hexdigest()=='0dd425f517a1a98183dde95d04831a24b55fa9a95deb8963bb05b24eecbbc757'
source=json.loads(projection)
assert source['commit']==COMMIT
if args.advisories:
    assert canonical(project(args.advisories.resolve()))==projection
    print('PASS: original advisory archive and bundled projection agree')
def readpub(s):
    return (ROOT/s).read_text(encoding='utf8')
rows=list(csv.DictReader(io.StringIO(readpub('data/04_FINAL_DATA/exact_repair_frontiers.csv'))))
assert len(rows)==3705
import functools as F, datetime as dt, collections as C, gzip,re
os.chdir(w)
m=types.ModuleType('original');exec(compile(readpub('code/original/job_261005_a5.py'),'original','exec'),m.__dict__);m.acc=F.lru_cache(maxsize=None)(m.acc)
records={}; counts=C.Counter(); raw_names=set(); bypkg=C.defaultdict(list); multi=[]
for path,o in sorted(source['records'].items()):
 counts['yaml']+=1
 if o.get('withdrawn'):counts['withdrawn']+=1;continue
 records[path]=o;groups=C.defaultdict(list)
 for af in o.get('affected') or []:
  pd=af.get('package') or {}
  if pd.get('ecosystem')=='PyPI' and pd.get('name'):
   raw_names.add(str(pd['name']));groups[m.norm(pd['name'])].append(af)
 for pk,afs in groups.items():
  bypkg[pk].append((path,o,afs))
  if len(afs)>1:multi.append((pk,path,len(afs)))
counts.update({'active':len(records),'raw_package_names':len(raw_names),'normalized_packages':len(bypkg),'multi_entry_groups':len(multi),'multi_entry_advisories':len(set(x[1] for x in multi))})
print(counts)
assert (counts['yaml'],counts['withdrawn'],counts['active'],counts['raw_package_names'])==(7723,271,7452,1552)
for line in readpub('data/inputs/publication_dates_97.tsv').splitlines():
 k,v=line.split('\t');pk,i=k.split('/');assert m.T(records[f'vulns/{pk}/PYSEC-{i}.yaml']['published'])==m.T(v)
errors=json.loads(readpub('data/04_FINAL_DATA/fetch_errors.json')); actual={(pk,o['id']) for pk in errors for _,o,_ in bypkg[pk]}; coverage=list(csv.DictReader(io.StringIO(readpub('data/inputs/pysec_404_package_advisory_coverage_30.csv'))));assert actual=={(r['package'],r['PYSEC_id']) for r in coverage}
print('dates 97, unavailable coverage',len(actual))
def fixed(a):return sorted(m.V(e['fixed']) for rg in a.get('ranges') or [] if rg.get('type')=='ECOSYSTEM' for e in rg.get('events') or [] if 'fixed' in e and m.V(e['fixed']) is not None)
def entries(path,pk):return [a for a in records[path].get('affected',[]) if (a.get('package')or{}).get('ecosystem')=='PyPI' and m.norm(a['package'].get('name'))==pk]
def key(r):return (r['package_norm'],r['predecessor'],r['secure_release'],r['event_time'])
sourceaudit=[]; mismatch=[]; linked_multi=[]
for r in rows:
 pk=r['package_norm']; afs=entries(r['source_path'],pk)
 pre,sec=m.V(r['predecessor']),m.V(r['secure_release']); cand=[m.V(v) for v in r['safe_candidates_at_event'].split(';') if v]
 matches=[i for i,a in enumerate(afs) if m.affected(pre,a) and not m.affected(sec,a) and ';'.join(str(v) for v in fixed(a) if pre<v<=sec)==r['matched_fixed'] and all(not m.affected(v,a) for v in cand)]
 if not matches:mismatch.append(key(r))
 union=lambda v:any(m.affected(v,a) for a in afs)
 removed=[str(v) for v in cand if union(v)];badsec=union(sec)
 badrecover={py:d['release'] for py,d in json.loads(r['recovery']).items() if d['release'] and union(m.V(d['release']))}
 if any(len(entries(path,pk))>1 for path in json.loads(r['source_paths'])):linked_multi.append(r)
 sourceaudit.append({'key':key(r),'advisory':r['group_id'],'entry_count':len(afs),'matching_entries':matches,'successor_affected':badsec,'removed_candidates':removed,'affected_recoveries':badrecover,'archived_loss':r['lost_supported_set']})
print('multi',multi,'mismatches',mismatch[:10],len(mismatch),'linked multi',len(linked_multi))
print([q for q in sourceaudit if q['entry_count']>1])
print([(r['package_norm'],r['predecessor'],r['secure_release'],r['group_ids'],r['lost_supported_set']) for r in linked_multi])
# confirm source path across all linked rows
linked=0; bad=[]
for r in rows:
 pre,sec=m.V(r['predecessor']),m.V(r['secure_release'])
 for sp in json.loads(r['source_paths']):
  linked+=1
  if not any(m.affected(pre,a) and not m.affected(sec,a) and any(pre<v<=sec for v in fixed(a)) for a in entries(sp,r['package_norm'])):bad.append((key(r),sp))
print(linked,len(bad),bad[:10])
assert not mismatch and not bad and linked==9284
assert len(multi)==1 and len(linked_multi)==1
meta_zip=zipfile.ZipFile(ROOT/'data/metadata/pypi_release_records.zip')
import copy
path=multi[0][1]; o=records[path]; a=entries(path,'mistral')
meta=json.loads(gzip.decompress(meta_zip.read('raw_pypi_project_json/mistral.json.gz')))
combined=copy.deepcopy(o); combined['affected']=[{'package':a[0]['package'],'ranges':[rg for x in a for rg in x.get('ranges',[])],'versions':[v for x in a for v in x.get('versions',[])]}]
cut=m.T(json.loads(readpub('data/04_FINAL_DATA/summary.json'))['generated_at'])
restricted={'releases':{v:[f for f in fs if (m.T(f.get('upload_time_iso_8601') or f.get('upload_time')) or cut+dt.timedelta(days=1))<=cut] for v,fs in meta['releases'].items()}}
restricted['releases']={v:fs for v,fs in restricted['releases'].items() if fs}
cases={}
for name,meta0 in [('oct30_retained',meta),('oct5_time_filtered',restricted)]:
 for mode,obj in [('entry',o),('union',combined)]:
  rr=m.build_advisory_events([{'path':path,'obj':obj}],{'mistral':meta0})
  cases[name+'_'+mode]=rr
  print(name,mode,len(rr),[(r['predecessor'],r['secure_release'],r['safe_candidates_at_event'],r['lost_supported_set']) for r in rr])
print('20.1.1',meta['releases'].get('20.1.1'))
assert len(cases['oct5_time_filtered_entry'])==1
assert cases['oct5_time_filtered_entry'][0]['secure_release']=='21.0.0'
assert not cases['oct5_time_filtered_union']
assert len(cases['oct30_retained_union'])==1 and cases['oct30_retained_union'][0]['secure_release']=='20.2.0'
assert not linked_multi[0]['lost_supported_set']
kept=[r for r in rows if key(r)!=key(linked_multi[0])]
summary={'advisory_archive_sha256':SOURCE_SHA256, 'commit':COMMIT, 'source_counts':dict(counts),'publication_dates_matched':97,'unavailable_package_advisories_matched':len(actual),'selected_entry_matches':len(rows)-len(mismatch),'linked_source_paths_matched':linked-len(bad),'multi_entry_groups':multi,'affected_archived_events':[q for q in sourceaudit if q['entry_count']>1],'mistral_reconstruction':cases,'exclusion_sensitivity':{'events':len(kept),'loss_events':sum(bool(r['lost_supported_set']) for r in kept),'loss_pairs':sum(int(r['lost_count']) for r in kept),'loss_rate':sum(bool(r['lost_supported_set']) for r in kept)/len(kept),'nonempty_supported_predecessors':sum(bool(r['supported_pred_set']) for r in kept)}, 'scope':'Original archive identities plus a paired Mistral reconstruction on retained October 30 metadata, with and without a file upload cutoff at the October 5 generation timestamp. The original October 5 live API responses remain a separate historical input.'}
(w/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True))
(w/'archived_source_audit.json').write_text(json.dumps(sourceaudit,indent=2))

expected=json.loads((ROOT/'validation/expected_advisory_checks.json').read_text())
assert json.loads(json.dumps(summary))==expected['summary'], 'Advisory audit summary differs from the reference.'
assert hashlib.sha256((w/'archived_source_audit.json').read_bytes()).hexdigest()==expected['source_audit_sha256']
print('PASS: advisory source audit and Mistral exclusion sensitivity')
