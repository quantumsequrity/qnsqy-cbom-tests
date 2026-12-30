"""add_row.py ROW PROJECTS: puts one project into the table of the library, which stays sorted by key."""
import json, pathlib, sys

row = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
file = pathlib.Path(sys.argv[2])
table = json.loads(file.read_text(encoding='utf-8'))
if any(p['key'] == row['key'] for p in table['projects']): sys.exit('this project is in the table already')
table['projects'] = sorted(table['projects'] + [row], key=lambda p: p['key'])
file.write_text(json.dumps(table, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
