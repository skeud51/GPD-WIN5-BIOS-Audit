from pathlib import Path
import html,re,zipfile,hashlib,csv
R=Path(__file__).resolve().parents[1]
src=R/'Rapport-GPD-BIOS-001.md'
out=src.with_suffix('.html')
md=src.read_text(encoding="utf-8")
links=re.findall(r'\]\(([^)]+)\)',md)
files=[s for s in links if not s.startswith("https://")]
assert all((R/s).is_file() for s in files)
for digest in re.findall(r'\b[A-F0-9]{64}\b',md):
    assert (digest in (R/'preuves/inventaire.csv').read_text('utf-8-sig'))
def inline(t):
    s=html.escape(t)
    s=re.sub(r'\[([^\]]+)\]\(([^)]+)\)',r'<a href="\2">\1</a>',s)
    s=re.sub(r'\*\*(.*?)\*\*',r'<strong>\1</strong>',s)
    s=re.sub(r'`([^`]+)`',r'<code>\1</code>',s)
    return s
css="""
:root{--ink:#172a38;--teal:#086760;--rule:#d6e0e2}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#f1f5f6;font:16px/1.6 'Segoe UI',system-ui,sans-serif}
article{max-width:1060px;margin:2.4em auto;background:white;padding:clamp(22px,6vw,78px);border-top:7px solid var(--teal);box-shadow:0 6px 25px #16343f0a}
header{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;font-size:12px;color:#37625e;letter-spacing:1.6px;font-weight:650}
h1,h2,h3{line-height:1.2;letter-spacing:-.03em;break-after:avoid}
h1{font-size:clamp(31px,4.2vw,48px);margin:.65em 0 .45em}
h2{font-size:27px;border-top:1px solid var(--rule);padding-top:1.15em;margin-top:1.8em}
h3{font-size:21px;margin-top:1.4em}
a{color:var(--teal);text-decoration-thickness:1px;text-underline-offset:3px}
a:hover{color:#953d12}
p,li{margin:1em 0} li::marker{font-weight:bold;color:var(--teal)}
aside{background:#e8f5f2;padding:18px 22px;border-left:4px solid var(--teal);font-size:18px;margin:1.5em 0}
nav{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:14px;border:1px solid var(--rule);padding:13px 18px;margin:30px 0}
nav a{text-decoration:none;font-weight:600}
div.tbl{overflow-x:auto;margin:22px 0}
table{width:100%;border-collapse:collapse;font-size:14.5px;line-height:1.45;text-align:left}
th{background:#173544;color:#fff;font-weight:600}
th,td{padding:10px 12px;border-bottom:1px solid var(--rule);vertical-align:top}
tr:nth-child(even){background:#f1f6f7}
td:first-child{font-weight:600}
tr{break-inside:avoid}
strong{font-weight:650;color:#0c303e}
code{font:90% Consolas,monospace;overflow-wrap:anywhere;background:#eef3f6;color:#184965;padding:1px 3px;border-radius:3px}
footer{margin-top:3em;border-top:1px solid var(--rule);padding-top:1.5em;font-size:13px;color:#4e656a}
@media print{body{background:white;font-size:10pt}article{padding:0;box-shadow:none;margin:0}nav{display:none}h1{font-size:24pt}h2{font-size:16pt}h3{font-size:13pt}table{font-size:8.5pt}th{background:white;color:#173544}td,th{padding:5px}a{color:#164c52}aside{font-size:11pt}div.tbl{overflow:visible}p{orphans:3;widows:3}}
"""
parts=['<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>GPD WIN 5 · Comparatif des BIOS 2.25 et 2.29</title><style>'+css+'</style></head><body><article id="haut"><header><span>GPD-BIOS-001</span><span>ANALYSE STATIQUE &nbsp; / &nbsp; WIN 5</span></header>']
toc=['Bilan','Mémoire','Composants AMD','WinRE et redémarrage','ACPI et USB','Modules UEFI','Empreintes']
idx=0
for block in md.strip().split('\n\n'):
    lines=block.splitlines()
    if block.startswith('# '):parts.append('<h1>'+inline(block[2:])+'</h1>')
    elif block.startswith('## '):
        if not idx:parts.append('<nav>'+''.join(f'<a href="#s{i}">{i}. {name}</a>' for i,name in enumerate(toc,1))+'</nav>')
        idx+=1
        parts.append(f'<h2 id="s{idx}">'+inline(block[3:])+'</h2>')
    elif block.startswith('### '):parts.append('<h3>'+inline(block[4:])+'</h3>')
    elif block.startswith('> '):parts.append('<aside>'+inline(block[2:])+'</aside>')
    elif block.startswith('|'):
        parts.append('<div class="tbl"><table>')
        nc=lines[0].count('|')
        for j,line in enumerate(lines):
            if j==1:continue
            assert line.count('|')==nc
            tag='td' if j else 'th'
            if j==0:parts.append('<thead>')
            parts.append('<tr>'+''.join('<'+tag+'>'+inline(cell.strip())+'</'+tag+'>' for cell in line.strip('|').split('|'))+'</tr>')
            if j==0:parts.append('</thead><tbody>')
        parts.append('</tbody></table></div>')
    elif block.startswith('1. '):parts.append('<ol>'+''.join('<li>'+inline(t[3:])+'</li>' for t in lines)+'</ol>')
    else:parts.append('<p>'+'<br>'.join(inline(s.strip()) for s in lines)+'</p>')
parts.append('<footer>GPD-BIOS-001 &nbsp; / &nbsp; Les liens de preuve ouvrent les relevés locaux du dossier « preuves ». &nbsp; <a href="#haut">Retour au début</a></footer></article></body></html>')
page='\n'.join(parts)
assert idx==7 and page.count('<a href=')==len(links)+8
out.write_text(page,encoding='utf-8')
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest().upper()
items=[out,src,*sorted((R/'preuves').glob('*')),R/'scripts'/'audit.py',R/'scripts'/'publier.py',R/'v225/uefi.jsonl',R/'v229/uefi.jsonl']
manifest=R/'SHA256-preuves.txt'
manifest.write_text(''.join(f'{h(p)}  {p.relative_to(R).as_posix()}\n' for p in items),encoding='utf-8')
z=R/'GPD-BIOS-001-rapport-et-preuves.zip'
with zipfile.ZipFile(z,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=8) as f:
    for p in items+[manifest]:
        assert p.suffix.lower() in ('.csv','.md','.html','.txt','.py','.jsonl')
        f.write(p,p.relative_to(R).as_posix())
with zipfile.ZipFile(z) as f:
    assert f.testzip() is None
    assert set(files).issubset(f.namelist())
    for line in f.read('SHA256-preuves.txt').decode().splitlines():
        digest,name=line.split('  ',1)
        assert hashlib.sha256(f.read(name)).hexdigest().upper()==digest
    print(len(f.namelist()),'fichiers validés,',len(files),'liens locaux,',len(links)-len(files),'liens publics')
print(out.stat().st_size,z.stat().st_size,h(z))
