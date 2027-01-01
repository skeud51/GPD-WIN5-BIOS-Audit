"""GPD-BIOS-001. Traitement statique des deux flux UTEF 1 d'UEFIExtract 0.42.
Python >= 3.11, bibliothèque standard. Ne lance ni programme externe ni code extrait.
"""
from pathlib import Path
import collections, csv, difflib, hashlib, json, re, struct, zlib
R=Path(__file__).resolve().parents[1]
P=R/'preuves'
P.mkdir(exist_ok=True)
def sha(x): return hashlib.sha256(x).hexdigest().upper()
def hx(i): return '0x%08X'%i
def field(x,key):
    return next((s.split(': ',1)[1] for s in x.get('info','').splitlines() if s.startswith(key+': ')),'')
def put(name,rows):
    rows=list(rows)
    with (P/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys(),delimiter=';')
        w.writeheader()
        w.writerows(rows)
def eq(x,y):return 'identique' if x==y else 'différent'
def up(path):return path.rpartition('.')[0]
def by(items,key):
    out={key(x):x for x in items}
    assert len(out)==len(items)
    return out
def fmt(x):return x.get('text') or x.get('name','')
def concat(values):
    return b''.join(struct.pack('<I',len(v))+v for v in values)
class Bio:
    def __init__(self,v):
        self.v=v
        root=R/('v'+v)
        rows=[json.loads(line) for line in (root/'uefi.jsonl').read_text('utf-8-sig').splitlines()]
        self.s=(root/'decomp.bin').read_bytes()
        img=next((root/'contenu').glob('*.bin')).read_bytes()
        assert rows[-1]['exit_code']==0 and rows[0]['program_version']=='0.42.0'
        assert self.s[:len(img)]==img and sha(img)==rows[0]['image']['sha256'].upper()
        assert sha(self.s)==rows[0]['data']['sha256'].upper()
        self.msg=[r for r in rows if r['kind']=='message']
        self.all=[r for r in rows if r['kind']=='item']
        self.path=by(self.all,lambda r:r['path'])
        self.children=collections.defaultdict(list)
        for x in self.all:self.children[up(x['path'])].append(x)
        self.files=by([r for r in self.get('file') if r['subtype']!='pad'],lambda x:(up(x['path']),x['guid']))
    def get(self,t):return [r for r in self.all if r['type']==t]
    def data(self,r):
        i=r['at'];n=r['header']+r['body']+r.get('tail',0)
        assert i+n<=len(self.s)
        return self.s[i:i+n]
    def body(self,r):return self.s[r['at']+r['header']:r['at']+r['header']+r['body']]
    def owner(self,x):
        while x['type']!='file' and up(x['path']):x=self.path[up(x['path'])]
        return x
    def own_sections(self,x):
        for r in self.children[x['path']]:
            if r['type']=='section':
                if r.get('inner') and any(c['type']=='section' for c in self.children[r['path']]):
                    yield from self.own_sections(r)
                else:yield r
    def clear(self,r):
        if 'inner' not in r:return self.body(r)
        a=r['inner'];return self.s[a['at']:a['at']+a['size']]
    def logical(self,x):
        # Sections de ce FFS uniquement. Les volumes enfants sont traités aussi comme volumes individuels.
        parts=list(self.own_sections(x))
        if not parts:return self.body(x)
        return concat([bytes([r['number']])+self.clear(r) for r in parts])
    def find(self,i):
        return max((x for x in self.all if x['at']<=i<x['at']+x['header']+x['body']),key=lambda r:r['path'].count('.'))
A,B=map(Bio,('225','229'))
bios=[A,B]
assert A.files.keys()==B.files.keys()
put('inventaire',({'chemin':f.relative_to(R).as_posix(),'octets':f.stat().st_size,'sha256':sha(f.read_bytes())}
    for path in ('archives','v225','v229','tools') for f in sorted((R/path).rglob('*')) if f.is_file()))
put('messages',[dict(bios=g.v,niveau=r['level'],code=r['code'],message=r['text']) for g in bios for r in g.msg])
put('identification',[dict(bios=g.v,type=r['type'],noeud=r['path'],offset=hx(r['at']),description=r['info'].strip().replace('\n',' | ')) for g in bios for r in g.all if r['type'] in ('ami-firmware-id','amd-microcode','embedded-controller-firmware','ami-sign-on')])
put('volumes',[dict(bios=g.v,path=x['path'],guid=x.get('guid',''),type=x['subtype'],decomp=hx(x['at']),taille=len(g.data(x)),sha256=sha(g.data(x))) for g in bios for x in g.get('volume')])
put('sections',[dict(bios=g.v,path=r['path'],guid_ffs=g.owner(r).get('guid',''),module=fmt(g.owner(r)),type=r['subtype'],algo=r.get('packing',''),decomp=hx(r['at']),octets=r['body'],sha256_corps=sha(g.body(r)),octets_deballes=len(g.clear(r)),sha256_deballe=sha(g.clear(r))) for g in bios for r in g.get('section')])
def executable(p):
    def u16(o):return struct.unpack_from('<H',p,o)[0]
    def u32(o):return struct.unpack_from('<I',p,o)[0]
    def u64(o):return struct.unpack_from('<Q',p,o)[0]
    if p[:2]==b'MZ':
        pe=u32(60)
        assert p[pe:pe+4]==b'PE\0\0'
        o=pe+24; n=u16(pe+6); delta=0; table=o+u16(pe+20)
        is64=u16(o)==0x20b
        base=u64(o+24) if is64 else u32(o+28)
        rd=o+(112 if is64 else 96)+40
        rr,rs=(u32(rd),u32(rd+4)) if rd+8<=table else (0,0)
        stamp=u32(pe+8)
    else:
        assert p[:2]==b'VZ'
        delta=u16(6)-40; table=40; n=p[4]; base=u64(16)
        rr,rs=u32(24),u32(28);stamp=''
    secs=[]
    for i in range(n):
        pos=table+40*i
        name,vs,rva,sz,ptr=struct.unpack_from('<8sIIII',p,pos)
        if sz:
            assert 0<=ptr-delta and ptr-delta+sz<=len(p)
            secs.append((name.strip(b'\0'),rva,ptr-delta,sz,u32(pos+36)))
    def ptr(rva):
        return next((k+rva-v for _,v,k,z,_ in secs if v<=rva<v+z),None)
    norm=bytearray(p); applied=0; skip=0
    if base and rr and rs:
        j=ptr(rr)
        if j is None:skip+=1
        else:
            end=j+rs
            while j+8<=end:
                page,size=struct.unpack_from('<II',p,j)
                if size==0:break
                assert size>=8 and j+size<=end
                for pos in range(j+8,j+size,2):
                    t=u16(pos);typ=t>>12
                    if not typ:continue
                    k=ptr(page+(t&4095))
                    width={3:4,10:8}.get(typ)
                    if width and k is not None and k+width<=len(p):
                        value=(int.from_bytes(p[k:k+width],'little')-base)%(1<<(8*width))
                        norm[k:k+width]=value.to_bytes(width,'little');applied+=1
                    else:skip+=1
                j+=size
    def get(buf):
        blocks=[bytes(buf[k:k+z]) for nm,v,k,z,flags in secs if (flags&0x20000000) or nm==b'.text']
        assert len(blocks)>0
        return blocks[0] if len(blocks)==1 else concat(blocks)
    return dict(code=get(p),norm=get(norm),base=hex(base),relocs=applied,ignores=skip,stamp=stamp,
                sections=','.join(nm.decode('ascii','replace') for nm,v,k,z,f in secs if f&0x20000000 or nm==b'.text'))
modules=[];codes=[]
for (vol,guid),x in A.files.items():
    y=B.files[vol,guid]
    assert A.path[vol]['guid']==B.path[vol]['guid']
    pair=((A,x),(B,y))
    l,u=[g.logical(z) for g,z in pair]
    k=dict(guid=guid,module225=fmt(x),module229=fmt(y),volume=vol,guid_volume=A.path[vol]['guid'],path225=x['path'],path229=y['path'],type225=x['subtype'],type229=y['subtype'])
    s=dict(**k,etat=eq(l,u),format_brut=eq(A.data(x),B.data(y)),taille225=len(l),taille229=len(u),sha256_logique225=sha(l),sha256_logique229=sha(u),sha256_ffs225=sha(A.data(x)),sha256_ffs229=sha(B.data(y)))
    per=[[r for r in g.own_sections(z) if r['subtype'] in ('pe32','te')] for g,z in pair]
    assert len(per[0])==len(per[1])<=1
    s['code_normalise']=''
    if per[0]:
        p,q=per[0][0],per[1][0]
        j,h=[executable(g.body(r)) for g,r in ((A,p),(B,q))]
        s['code_normalise']=eq(j['norm'],h['norm'])
        row=dict(**k,format225=p['subtype'],format229=q['subtype'],etat_image=eq(A.body(p),B.body(q)),etat_code=eq(j['code'],h['code']),normalise=s['code_normalise'])
        for v,r,w in [('225',p,j),('229',q,h)]:
            row.update({'taille_code'+v:len(w['code']),'sha_code'+v:sha(w['code']),'sha_normalise'+v:sha(w['norm']),**{key+v:val for key,val in w.items() if key not in ('code','norm')}})
        codes.append(row)
    modules.append(s)
put('modules-UEFI',modules)
put('executables-UEFI',codes)
for name,rows,keys in [('FFS',modules,['etat','format_brut']),('PE-TE',codes,['etat_image','etat_code','normalise'])]:
    print(name,len(rows),'guids',len(set(x['guid'] for x in rows)))
    for k in keys:print(k,collections.Counter(x[k] for x in rows),'uniques modif',len(set(x['guid'] for x in rows if x[k]!='identique')))
print('relocs non normalisées',sum(r['ignores225']+r['ignores229'] for r in codes))

def diff(p,q):
    if len(p)!=len(q):return 'tailles différentes'
    return sum(i!=j for i,j in zip(p,q))
def detail(p,q):
    if len(p)!=len(q):return ''
    return ' '.join('%X:%02X>%02X'%(k,u,v) for k,(u,v) in enumerate(zip(p,q)) if u!=v)
def pairrow(x,y):
    p,q=A.data(x),B.data(y)
    return dict(nom=x.get('name',''),texte=x.get('text',''),type=x['type'],path225=x['path'],path229=y['path'],offset225=hx(x['at']),offset229=hx(y['at']),long225=len(p),long229=len(q),etat=eq(p,q),sha225=sha(p),sha229=sha(q))
def pairs(t,key):
    s,h=[by(g.get(t),lambda x:key(g,x)) for g in bios]
    assert s.keys()==h.keys(),(s.keys()-h.keys(),h.keys()-s.keys())
    return [(x,h[k]) for k,x in s.items()]
acpi=[];variations=[]
for x,y in pairs('acpi-table',lambda g,x:(g.owner(x)['guid'],x['text'])):
    p,q=A.data(x),B.data(y)
    r=pairrow(x,y)
    r.update(guid=A.owner(x)['guid'],corps_aml_ou_donnees=eq(p[36:],q[36:]),somme225=sum(p)%256,somme229=sum(q)%256)
    acpi.append(r)
    if p!=q:
        for g,raw in ((A,p),(B,q)):
            root=R/('v'+g.v)/'ACPI';root.mkdir(exist_ok=True)
            (root/(re.sub(r'\W','_',x['text'])+'.bin')).write_bytes(raw)
        for op,i,j,k,l in difflib.SequenceMatcher(None,p,q,autojunk=False).get_opcodes():
            if op!='equal':variations.append(dict(table=x['text'],operation=op,offset225=hex(i),offset229=hex(k),ancien=p[i:j].hex(' '),nouveau=q[k:l].hex(' ')))
put('ACPI',acpi);put('ACPI-differences',variations)
print('ACPI',len(acpi),'sommes non nulles',[(x['texte'],x['somme225'],x['somme229']) for x in acpi if x['somme225'] or x['somme229']])
nvar=[]
for x,y in pairs('nvar-entry',lambda g,x:(x['path'],x['text'])):
    nvar.append(dict(**pairrow(x,y),delta_corps=detail(A.body(x),B.body(y))))
put('NVAR',nvar)
controls=[]
for t in ('usbc-controller-firmware','embedded-controller-firmware','amd-microcode','secure-boot-keys','option-rom'):
    for x,y in pairs(t,lambda g,x:(x['path'].split('.')[1],g.owner(x).get('guid',''),x.get('name',''), x['path'] if t!='option-rom' else '')):
        p,q=A.data(x),B.data(y)
        r=dict(**pairrow(x,y),octets_distincts=diff(p,q),metadata225='',metadata229='')
        if 'embedded-controller' in t:
            for v,raw in zip(('225','229'),(p,q)):r['metadata'+v]=raw[0x7f80:0x7faf].replace(b'\0',b' ').decode('ascii','replace')
        controls.append(r)
put('controleurs',controls)
print('composants',collections.Counter((x['type'],x['etat']) for x in controls))
def psp_key(g,x):
    path=x['path'].split('.')
    return (path[1],g.path[up(x['path'])].get('name',''),x['subtype'],x['name'],x.get('text',''))
def ps1(raw):
    if raw[16:20]!=b'$PS1':return '',None
    return hx(int.from_bytes(raw[0x60:0x64],'little')),raw[0x48]
psp=[]
for x,y in pairs('psp-file',psp_key):
    r=pairrow(x,y)
    r['branche']=x['path'].split('.')[1];r['niveau']=x['path'].count('.')
    bodies=[]
    for g,z in ((A,x),(B,y)):
        p=g.data(z);v=g.v
        vid,compress=ps1(p)
        r['champ_60_'+v]=vid
        r['signature_'+v]=field(z,'Signature')
        mode='';s=None
        if vid and z['name'] in ('SMU firmware','SMU firmware 2','MP5 firmware','Management SMU microcode','Mini-SMU'):
            size=struct.unpack_from('<I',p,0x50)[0]
            assert size<2**21
            if compress==1:
                mode='zlib'
                obj=zlib.decompressobj()
                s=obj.decompress(p[256:],size+1)
                assert obj.eof
            else:
                assert compress==0
                mode='brut';s=p[256:256+size]
            assert len(s)==size
            if z['name'] in ('SMU firmware','SMU firmware 2','MP5 firmware'):
                assert p[0x60:0x64]*2==s[:8]
            bodies.append(s)
        r['emballage'+v]=mode
        r['sha_charge'+v]=sha(s) if s else ''
        r['taille_charge'+v]=len(s) if s else ''
    r['etat_charge']=eq(*bodies) if bodies else ''
    psp.append(r)
put('AMD-PSP-SMU',psp)
print('PSP racine',collections.Counter((r['branche'],r['etat']) for r in psp if r['niveau']==2))
for r in psp:
    if r['branche']=='28' and r['etat_charge']:print(r['nom'],r['etat_charge'],r['taille_charge225'],r['taille_charge229'])
apcb=[];spd=[]
for g in bios:
    for x in g.all:
        if x['type'] not in ('apcb-group','apcb-entry'):continue
        row=dict(bios=g.v,path=x['path'],groupe=fmt(g.path[up(x['path'])]) if x['type']=='apcb-entry' else fmt(x),nom=fmt(x),at=hx(x['at']),instance=field(x,'Instance'),masque=field(x,'Board mask'),priorite=field(x,'Priority mask'),taille=x['body'],sha256=sha(g.data(x)),sha256_corps=sha(g.body(x)),valeurs=' '.join(s.strip() for s in x['info'].splitlines() if s.startswith('  ') and ': ' in s))
        apcb.append(row)
        if 'SPD information' in fmt(x):
            parts=re.findall(rb'[A-Z0-9][A-Z0-9 -]{9,}',g.body(x))
            spd.append(dict(**row,reference=' '.join(p.decode().strip() for p in parts)))
put('APCB',apcb)
for r in spd:r['corps_connu_autre_version']=any(q['bios']!=r['bios'] and r['sha256_corps']==q['sha256_corps'] for q in spd)
put('SPD',spd)
print('SPD',collections.Counter((r['bios'],r['corps_connu_autre_version']) for r in spd))
for g in bios:
    print('unique SPD',g.v,len({r['sha256_corps'] for r in spd if r['bios']==g.v}))
agesa=[];search=[]
for g in bios:
    for m in re.finditer(rb'AGESA!V9\x00(StrixHaloPI-FP11 [0-9.a-z]+)',g.s):
        t=g.find(m.start());z=g.owner(t)
        agesa.append(dict(bios=g.v,texte=m[1].decode(),at_texte=hx(m.start(1)),dans_FFS=hex(m.start(1)-z['at']),guid=z.get('guid',''),module=fmt(z),section=t['path'],path_ffs=z['path'],position_UTeF=json.dumps(t['place'])))
    lo=g.s.lower()
    for word in ('WinRE','Winre.wim','Windows Recovery','ReAgent.xml','RecoverySequence','winload.efi','bootmgfw.efi','BootNext','ResetSystem','OsIndications','7500MT/S','8000MT/S'):
        for enc in ('ascii','utf-16le'):
            hits=list(re.finditer(re.escape(word.lower().encode(enc)),lo))
            search.append(dict(bios=g.v,recherche=word,codage=enc,occurrences=len(hits),offsets=' '.join(hx(m.start()) for m in hits),modules=' | '.join(fmt(g.owner(g.find(m.start()))) for m in hits)))
put('AGESA',agesa)
put('recherche',search)
print('AGESA',[(x['bios'],x['module'],x['at_texte']) for x in agesa])

# Recherche complémentaire de tables AML incluses dans les exécutables, hors parseur.
def extra_aml(g):
    known={x['at'] for x in g.get('acpi-table')}
    ans=[]
    for m in re.finditer(rb'SSDT|DSDT',g.s):
        i=m.start();size=struct.unpack_from('<I',g.s,i+4)[0]
        if i in known or not 36<=size<=1000000:continue
        p=g.s[i:i+size]
        if len(p)==size and sum(p)%256==0:
            z=g.find(i)
            ans.append(dict(type='ACPI-incorporee',name=fmt(g.owner(z)),text=p[:4].decode()+' '+p[16:24].strip(b'\0 ').decode(),at=i,header=36,body=size-36,path=z['path']))
    return ans
xx,yy=map(extra_aml,bios)
assert len(xx)==len(yy)==1 and xx[0]['text']==yy[0]['text']=='SSDT ALIB'
x,y=xx[0],yy[0]
p,q=A.data(x),B.data(y)
assert A.owner(x)['guid']==B.owner(y)['guid']
acpi.append(dict(**pairrow(x,y),guid=A.owner(x)['guid'],corps_aml_ou_donnees=eq(p[36:],q[36:]),somme225=sum(p)%256,somme229=sum(q)%256))
for g,r in ((A,x),(B,y)):
    (R/('v'+g.v)/'ACPI'/'SSDT_ALIB.bin').write_bytes(g.data(r))
assert q[8581:8590]==bytes.fromhex('a2 08 93 41 31 35 38 0a 00')
assert p[8514:8581]==q[8514:8581] and p[8581:]==q[8590:]
assert all(bytes.fromhex('0c 78 09 b1 03 13 00 40 5e 41 31 35 38 20') in v for v in (p,q))
for op,i,j,k,l in difflib.SequenceMatcher(None,p,q).get_opcodes():
    if op!='equal':variations.append(dict(table=x['text'],operation=op,offset225=hex(i),offset229=hex(k),ancien=p[i:j].hex(' '),nouveau=q[k:l].hex(' ')))
put('ACPI',acpi);put('ACPI-differences',variations)
print('ACPI final',collections.Counter(x['etat'] for x in acpi))
sb=[]
for t in ('secure-boot-keys','signature-list'):
    for x,y in pairs(t,lambda g,x:(g.owner(x)['guid'],x.get('text',''),field(x,'Variable'))):
        sb.append(dict(**pairrow(x,y),variable=field(x,'Variable'),corps=eq(A.body(x),B.body(y)),sha_corps225=sha(A.body(x)),sha_corps229=sha(B.body(y)),heure225=field(x,'Time'),heure229=field(y,'Time')))
put('SecureBoot',sb)
assert all(x['corps']=='identique' for x in sb)
# Une chaîne HII en-US ciblée. Échec explicite si un bloc non pris en charge apparaît.
def strings(p):
    i=p.index(b'en-US\x00')+6; j=1;res={}
    while i<len(p) and p[i]:
        if p[i]==20:
            st=i+1;i=st
            while i+2<=len(p) and p[i:i+2]!=b'\0\0':i+=2
            res[j]=p[st:i].decode('utf-16le');i+=2;j+=1
        elif p[i]==0x22:j+=p[i+1];i+=2
        elif p[i]==0x21:j+=int.from_bytes(p[i+1:i+3],'little');i+=3
        else:raise ValueError((i,p[i]))
    return res
options=[];memory=[]
for g in bios:
    x=next(x for x in g.get('file') if fmt(x)=='CbsSetupDxeSTXH')
    p=g.data(x);ss=strings(p)
    assert bytes.fromhex('24 1f 02 75 99 3a 7a 64 82 4c 99 8e 52 ef 94 86 a2 47 00 50 f2 05')+b'AmdSetup\0' in p
    for opcode in ('05 91 cf 00 d0 00 42 00 00 50 5f 00','05 94 d1 00 d2 00 43 00 00 50 60 00'):
        pat=bytes.fromhex(opcode)
        assert p.count(pat)==1
        i=p.index(pat);label,helpid,question,store,offset=struct.unpack_from('<HHHHH',p,i+2)
        k=i+(p[i+1]&0x7f)
        while p[k]==9:
            n=p[k+1]&0x7f; assert n in (7,8)
            opt=struct.unpack_from('<H',p,k+2)[0]
            options.append(dict(bios=g.v,guid=x['guid'],varstore=hex(store),nom='AmdSetup',champ=hex(offset),id=hex(question),question=ss[label],aide=ss[helpid].replace('\r\n',' '),option=ss[opt],valeur=hex(int.from_bytes(p[k+6:k+n],'little')),flags=hex(p[k+4]),defaut=bool(p[k+4]&0x10),decomp_question=hx(x['at']+i),decomp_option=hx(x['at']+k),octets_option=p[k:k+n].hex(' ')))
            k+=n
        assert p[k:k+2]==b'\x29\x02'
    for z in g.get('nvar-entry'):
        if fmt(z)!='AmdSetup':continue
        value=int.from_bytes(g.body(z)[0x60:0x62],'little')
        assert any(o['defaut'] and o['champ']=='0x60' and o['bios']==g.v and o['valeur']==hex(value) for o in options)
        memory.append(dict(bios=g.v,objet='NVAR AmdSetup + 0x60',noeud=z['path'],offset=hx(z['at']+z['header']+0x60),donnee=hex(value),contexte=g.body(z)[0x5f:0x64].hex(' ')))
    for m in re.finditer(bytes.fromhex('b1 a1 59 1c'),g.s):
        i=m.start();z=g.find(i)
        if z['type']=='apcb-entry':
            assert g.s[i+4:i+8]==bytes.fromhex('4c 1d 00 00')
            memory.append(dict(bios=g.v,objet='APCB 1C59A1B1',noeud=z['path'],offset=hx(i),donnee='0x1d4c',contexte=g.s[i:i+8].hex(' ')))
        else:
            memory.append(dict(bios=g.v,objet=fmt(g.owner(z)),noeud=z['path'],offset=hx(i),donnee='UID dans le code',contexte=g.s[i-18:i+12].hex(' ')))
put('options-memoire',options);put('memoire',memory)
print('defauts',[(r['bios'],r['question'],r['option']) for r in options if r['defaut']])
# Signature des indices communs aux modules de réinitialisation. Hors relocation.
deltas=[];ref=(0x276,0x23a,0x277,0x244,0x243,0x278)
for key,x in A.files.items():
    y=B.files[key]
    imgs=[[g.body(r) for r in g.own_sections(z) if r['subtype'] in ('pe32','te')] for g,z in ((A,x),(B,y))]
    if not imgs[0]:continue
    p,q=imgs[0][0],imgs[1][0];n=diff(p,q);seq=''
    if type(n)==int and 0<n<=20:
        inds=[i for i in range(len(p)) if p[i]!=q[i]]
        if tuple(int.from_bytes(p[i:i+4],'little') for i in inds)==ref and tuple(int.from_bytes(q[i:i+4],'little') for i in inds)==tuple(v+1 for v in ref):seq='six indices +1'
    deltas.append(dict(guid=x['guid'],module=fmt(x),path225=x['path'],path229=y['path'],long225=len(p),long229=len(q),nb_octets_differents=n,signature=seq,delta_si_court=detail(p,q) if type(n)==int and n<=20 else ''))
put('deltas-images',deltas)
print('meme profil six indices',len({r['guid'] for r in deltas if r['signature']}))
put('PCD',[dict(bios=g.v,module=fmt(g.owner(x)),path=x['path'],taille=x['body'],tokens=field(x,'Tokens'),premier=field(x,'First token'),publics=field(x,'Public tokens'),sha256=sha(g.data(x))) for g in bios for x in g.get('pcd-database')])
print('Inventaires terminés.')

pcd=[]
for g in bios:
    for x in g.get('pcd-database'):
        if fmt(g.owner(x))!='PcdPeim':continue
        p=g.data(x)
        start=struct.unpack_from('<I',p,40)[0]
        for j in ref:
            k=j+int(g.v=='229')
            entry=struct.unpack_from('<I',p,start+4*(k-1))[0]
            idx=entry&0xfffff; size=entry>>24
            assert size in (1,4)
            val=p[idx:idx+size].hex(' ') if idx+size<=len(p) else 'non stockée'
            pcd.append(dict(bios=g.v,noeud=x['path'],ancien_indice=hex(j),indice=hex(k),entree=hx(entry),type_haut=hex(entry>>20),emplacement=hex(idx),octets=val))
assert len(pcd)==36
for i in ref:
    assert len({(r['type_haut'],r['octets']) for r in pcd if r['ancien_indice']==hex(i)})==1
put('indices-PCD',pcd)
# Contrôles de cohérence internes, pas d'accès à la machine cible.
assert len(agesa)==10 and len(acpi)==81
assert len({r['guid'] for r in modules})==448
assert sum(r['etat']=='identique' for r in modules)==196
assert len(codes)==489 and sum(r['normalise']=='identique' for r in codes)==216
assert len([r for r in controls if r['type']=='usbc-controller-firmware' and r['etat']=='identique'])==8
assert all(r['somme225']==r['somme229']==0 for r in acpi if not r['texte'].startswith('FIDT'))
assert all(len({q['etat'] for q in modules if q['guid']==r['guid']})==1 for r in modules)
assert all(len({q['normalise'] for q in codes if q['guid']==r['guid']})==1 for r in codes)
print('Contrôles de cohérence internes OK')

import lzma,uuid
checks=[]
for g in bios:
    for x in g.files.values():
        assert str(uuid.UUID(bytes_le=g.data(x)[:16])).upper()==x['guid']
    for x in g.all:
        if 'inner' not in x:continue
        p=g.body(x);r=x['inner']
        if x['packing']=='lzma':
            y=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=2**27).decompress(p,max_length=r['size']+1)
        else:
            assert x['packing']=='zlib'
            y=zlib.decompressobj().decompress(p,r['size']+1)
        assert y==g.clear(x)
        checks.append(dict(bios=g.v,noeud=x['path'],base_UTeF=hx(x['at']+x['header']),algorithme=x['packing'],longueur=len(p),sortie=len(y),sha_UEFIExtract=sha(g.clear(x)),sha_python=sha(y),egal=True))
put('contre-verification',checks)
print('Décompressions vérifiées avec Python',len(checks))
print('GUID FFS vérifiés en relisant les en-têtes',sum(len(g.files) for g in bios))
