# Counts the JUnit reports of a Gradle build. usage: junit.py PLANNED-CLASSES FOLDER
import glob, os, sys
import xml.etree.ElementTree as ET
rows = []
for f in sorted(glob.glob(sys.argv[2] + '/**/build/test-results/**/TEST-*.xml', recursive=True)):
    s = ET.parse(f).getroot()
    n = {k: int(s.get(k, 0)) for k in ('tests', 'failures', 'errors', 'skipped')}
    if n['tests']: rows.append((s.get('name').split('.')[-1], n['tests'] - n['failures'] - n['errors'] - n['skipped'], n['failures'] + n['errors'], n['skipped']))
out = ['| Test class | passed | failed | skipped |', '|---|---|---|---|'] + ['| %s | %d | %d | %d |' % r for r in rows]
out += ['', 'Classes planned %s, run %d. Tests passed %d, failed %d, skipped %d.' % (sys.argv[1], len(rows), *(sum(r[i] for r in rows) for i in (1, 2, 3)))]
print('\n'.join(out))
if p := os.environ.get('GITHUB_STEP_SUMMARY'): open(p, 'a').write('\n'.join(out) + '\n')
sys.exit(0 if len(rows) == int(sys.argv[1]) and not any(r[2] for r in rows) else 1)
