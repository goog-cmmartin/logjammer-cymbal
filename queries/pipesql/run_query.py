"""Run a Pipe SQL file through the secops-nl2sql validator and print rows compactly."""
import json
import subprocess
import sys

PY = '$HOME/GitHub/secops-agent-skills/venv/bin/python'
VALIDATOR = '$HOME/GitHub/secops-agent-skills/skills/secops-nl2sql/scripts/validate_sql.py'

for path in sys.argv[1:]:
    sql = open(path).read()
    res = subprocess.run([PY, VALIDATOR, '--execute', '--days', '1', sql], capture_output=True, text=True, cwd='/tmp')
    out = res.stdout + res.stderr
    open(path.replace('.sql', '.out'), 'w').write(out)
    print('==', path.rsplit('/', 1)[-1], out.splitlines()[0] if out else 'NO OUTPUT')
    try:
        rows = json.loads(out[out.find('['):])
    except ValueError:
        print(out[:2000])
        continue
    print(len(rows), 'rows')
    for r in rows:
        print(' | '.join(str(v)[:80] for v in r.values()))
