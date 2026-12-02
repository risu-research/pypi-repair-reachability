"""Compare recorded advisory counts and publication dates with a local frozen checkout."""
import argparse,csv,json,subprocess,yaml
from pathlib import Path
from datetime import datetime
R=Path(__file__).resolve().parents[1]; D=R/'data/inputs'
p=argparse.ArgumentParser();p.add_argument('--checkout',type=Path,required=True);a=p.parse_args(); root=a.checkout.resolve()
sha=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()
assert sha=='057d42b490eca0a5b406dae0ab7bcc84fb5086b0',sha
assert not subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=all'],text=True).strip(),'Use an unchanged checkout.'
files=sorted((root/'vulns').glob('**/PYSEC-*.yaml'));active={};withdrawn=0;packages=set()
for f in files:
    o=yaml.safe_load(f.read_text()) or {}
    if o.get('withdrawn'):withdrawn+=1;continue
    active[f.relative_to(root).as_posix()]=o
    for af in o.get('affected') or []:
        pd=af.get('package') or {}
        if pd.get('ecosystem')=='PyPI' and pd.get('name'):packages.add(str(pd['name']))
assert (len(files),withdrawn,len(active),len(packages))==(7723,271,7452,1552)
def date(s):
    if isinstance(s,datetime):return s
    return datetime.fromisoformat(str(s).replace('Z','+00:00'))
rows=(D/'publication_dates_97.tsv').read_text().splitlines(); assert len(rows)==97
for line in rows:
    key,when=line.split('\t');pkg,i=key.split('/');path=f'vulns/{pkg}/PYSEC-{i}.yaml';assert date(active[path]['published'])==date(when),path
coverage=list(csv.DictReader((D/'pysec_404_package_advisory_coverage_30.csv').open(newline='')));assert len(coverage)==30
errors=json.loads((R/'data/04_FINAL_DATA/fetch_errors.json').read_text());
import re
norm=lambda x: re.sub(r'[-_.]+','-',str(x).strip()).lower()
actual={(norm(af['package']['name']),o['id']) for o in active.values() for af in o.get('affected') or [] if (af.get('package') or {}).get('ecosystem')=='PyPI' and (af.get('package') or {}).get('name') and norm(af['package']['name']) in errors}
assert actual=={(r['package'],r['PYSEC_id']) for r in coverage},(len(actual),len(coverage))
print('PASS. Recorded advisory population, publication timestamps and unavailable-package coverage agree with the checkout.')
