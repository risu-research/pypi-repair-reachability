"""Replay recovered original release-level functions on the later Oct 30 cache.
Uses frozen event and safe candidate identities, not a new population reconstruction.
"""
import csv, json, gzip, zipfile, glob, hashlib, collections, functools, types, os, pathlib
import argparse
p=argparse.ArgumentParser()
p.add_argument('--original',type=pathlib.Path,required=True)
p.add_argument('--events',type=pathlib.Path,required=True)
p.add_argument('--raw',type=pathlib.Path,required=True)
p.add_argument('--output',type=pathlib.Path,required=True)
a=p.parse_args(); W=a.output.resolve(); W.mkdir(parents=True,exist_ok=True)
a.original=a.original.resolve(); a.events=a.events.resolve(); a.raw=a.raw.resolve()
os.chdir(W); src=a.original.read_bytes()
m=types.ModuleType('original_a5b'); exec(compile(src,str(a.original),'exec'),m.__dict__)
m.acc=functools.lru_cache(maxsize=None)(m.acc)
rows=list(csv.DictReader(a.events.open()))
by_pkg=collections.defaultdict(list)
for r in rows: by_pkg[r['package_norm']].append(r)
fields=['predecessor_upload','secure_upload','event_time','pred_runtime_set','supported_pred_set','safe_union_runtime_set','lost_supported_set']
counts=collections.Counter(); diffs=[]; ambiguity=[]; no_input=[]; orig_formula=[]
ss=lambda s:set(filter(None,s.split(';')))
with zipfile.ZipFile(a.raw) as raw:
    names={pathlib.PurePosixPath(n).name.removesuffix('.json.gz'):n for n in raw.namelist() if n.endswith('.json.gz')}
    for pkg,rs in by_pkg.items():
        if pkg not in names: no_input.extend([(pkg,r['predecessor'],r['secure_release'],'missing_project') for r in rs]);continue
        meta=json.loads(gzip.decompress(raw.read(names[pkg]))); rel,_=m.relmap(meta)
        for r in rs:
            key=[pkg,r['predecessor'],r['secure_release'],r['event_time']]
            P0=ss(r['supported_pred_set']); U0=ss(r['safe_union_runtime_set']); L0=ss(r['lost_supported_set']);
            if P0-U0!=L0: orig_formula.append([*key,m.fmt(P0-U0),m.fmt(L0)])
            p,s=m.V(r['predecessor']),m.V(r['secure_release']); safe=[m.V(v) for v in r['safe_candidates_at_event'].split(';') if v]
            if p not in rel or s not in rel or any(v not in rel for v in safe): no_input.append([*key,'missing_release']);continue
            t=m.T(r['event_time']); tp=m.up(rel[p]); ts=m.up(rel[s]);
            P,S,ap=m.rset(rel[p],t); U=set(); au=set()
            for v in safe:
                rv,_,a=m.rset(rel[v],t);U|=rv;au|=a
            L=(P&S)-ap-au-U
            pred_files=rel[p]; later=sum(1 for f in pred_files if (m.T(f.get('upload_time_iso_8601') or f.get('upload_time')) or t)>t)
            if later: counts['later_predecessor_files_events']+=1
            if any((m.T(f.get('upload_time_iso_8601') or f.get('upload_time')) or t)>t for v in safe for f in rel[v]): counts['later_safe_files_events']+=1
            if ap or au: ambiguity.append([*key,m.fmt(ap),m.fmt(au),m.fmt((P&S)-U),m.fmt(L)])
            actual={'predecessor_upload':tp.isoformat() if tp else None,'secure_upload':ts.isoformat() if ts else None,'event_time':max(tp,ts).isoformat() if tp and ts else None,'pred_runtime_set':m.fmt(P),'supported_pred_set':m.fmt(P&S),'safe_union_runtime_set':m.fmt(U),'lost_supported_set':m.fmt(L)}
            counts['evaluated']+=1
            d={f:{'original':r[f],'replay':actual[f]} for f in fields if r[f]!=actual[f]}
            for f in d: counts['different_'+f]+=1
            if not d: counts['all_fields_match']+=1
            else: diffs.append({'key':key,'differences':d})
            counts['loss_events']+=bool(L); counts['loss_pairs']+=len(L)
            counts['original_loss_events_in_evaluated']+=bool(L0); counts['original_loss_pairs_in_evaluated']+=len(L0)
# Audit archived formula even for missing projects independently
orig_formula=[]
for r in rows:
    P0=ss(r['supported_pred_set']); U0=ss(r['safe_union_runtime_set']); L0=ss(r['lost_supported_set'])
    if P0-U0!=L0: orig_formula.append([r['package_norm'],r['predecessor'],r['secure_release'],r['event_time'],m.fmt(P0-U0),m.fmt(L0)])
result={'scope':'October 30 raw project JSON; frozen October 5 event identities and candidate lists; original A5b functions; no new advisory or classifier fetch; not full population regeneration','counts':dict(counts),'missing':no_input,'differences':diffs,'ambiguous_events':ambiguity,'archived_simple_formula_differences':orig_formula,'source_sha256':hashlib.sha256(src).hexdigest()}
(W/'replay_audit.json').write_text(json.dumps(result,indent=2));print(json.dumps({k:result[k] for k in ['scope','counts','missing','archived_simple_formula_differences','source_sha256']},indent=2)); print('ambiguous',len(ambiguity),'diff events',len(diffs))
