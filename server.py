#!/usr/bin/env python3
"""Servidor da votação. Python 3.10+, sem dependências externas."""
import os, json, sqlite3, secrets, hashlib, hmac
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parent
DATA=Path(os.environ.get('DATA_DIR',str(ROOT/'dados')))
DATA.mkdir(parents=True,exist_ok=True)
DB=DATA/'votacao.sqlite3'
KEYS=DATA/'acessos.json'
N=20; C=6

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def connect(): return sqlite3.connect(DB,timeout=15)
def initialize():
    with connect() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, used INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS ballots(id TEXT PRIMARY KEY, votes TEXT NOT NULL); CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT OR IGNORE INTO settings VALUES('closed','0');''')
        if not db.execute('SELECT count(*) FROM tokens').fetchone()[0]:
            codes=[secrets.token_urlsafe(12) for _ in range(C)]
            password=os.environ.get('ADMIN_PASSWORD') or secrets.token_urlsafe(20)
            db.executemany('INSERT INTO tokens(hash) VALUES(?)',[(digest(x),) for x in codes])
            db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)',('admin_hash',digest(password)))
            KEYS.write_text(json.dumps({'senha_organizador':password,'codigos_individuais':codes},indent=2),encoding='utf-8')
            try: KEYS.chmod(0o600)
            except OSError: pass
        if os.environ.get('ADMIN_PASSWORD'):
            db.execute('UPDATE settings SET value=? WHERE key=? AND value<>?',(digest(os.environ['ADMIN_PASSWORD']),'admin_hash',digest(os.environ['ADMIN_PASSWORD'])))
    print('Acessos iniciais: '+str(KEYS),flush=True)

def closed(db):return db.execute("SELECT value FROM settings WHERE key='closed'").fetchone()[0]=='1'
def authorized(db,p):
    return isinstance(p,str) and hmac.compare_digest(digest(p),db.execute("SELECT value FROM settings WHERE key='admin_hash'").fetchone()[0])

class Handler(BaseHTTPRequestHandler):
    def send(self,status,data,ctype='application/json; charset=utf-8'):
        if not isinstance(data,bytes):data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.end_headers();self.wfile.write(data)
    def do_GET(self):
        if urlsplit(self.path).path in ('/','/index.html'):self.send(200,(ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        else:self.send(404,{'error':'Não encontrado.'})
    def do_POST(self):
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=12000:raise ValueError()
            d=json.loads(self.rfile.read(length));assert isinstance(d,dict)
        except Exception:self.send(400,{'error':'Solicitação inválida.'});return
        path=urlsplit(self.path).path
        try:
            with connect() as db:
                if path in ('/api/check','/api/vote'):
                    t=d.get('token');
                    if not isinstance(t,str):self.send(400,{'error':'Código inválido.'});return
                    if path=='/api/vote':db.execute('BEGIN IMMEDIATE')
                    if closed(db):self.send(403,{'error':'A votação está encerrada.'});return
                    row=db.execute('SELECT used FROM tokens WHERE hash=?',(digest(t),)).fetchone()
                    if row is None:self.send(403,{'error':'Código inválido.'});return
                    if row[0]:self.send(409,{'error':'Este código já foi utilizado.'});return
                    if path=='/api/check':self.send(200,{'ok':True});return
                    votes=d.get('votes')
                    if not isinstance(votes,list) or len(votes)!=N or any(type(v)!=int or not -1<=v<C for v in votes):self.send(400,{'error':'Cédula inválida.'});return
                    db.execute('UPDATE tokens SET used=1 WHERE hash=?',(digest(t),));db.execute('INSERT INTO ballots VALUES(?,?)',(secrets.token_hex(24),json.dumps(votes)));db.commit();self.send(200,{'ok':True});return
                if path not in ('/api/results','/api/status'):self.send(404,{'error':'Não encontrado.'});return
                if not authorized(db,d.get('password')):self.send(403,{'error':'Senha inválida.'});return
                if path=='/api/status':
                    if type(d.get('closed')) is not bool:self.send(400,{'error':'Estado inválido.'});return
                    db.execute("UPDATE settings SET value=? WHERE key='closed'",('1' if d['closed'] else '0',));db.commit();self.send(200,{'ok':True});return
                db.execute('BEGIN')
                ballots=[json.loads(x[0]) for x in db.execute('SELECT votes FROM ballots')]
                cats=[{'counts':[sum(v[i]==j for v in ballots) for j in range(C)],'abstentions':sum(v[i]==-1 for v in ballots)} for i in range(N)]
                self.send(200,{'total':len(ballots),'categories':cats,'closed':closed(db)})
        except Exception as e:
            print('Erro interno:',type(e).__name__,flush=True);self.send(500,{'error':'Falha no servidor. Tente novamente.'})
    def log_message(self,*args):pass

if __name__=='__main__':
    initialize();port=int(os.environ.get('PORT','8000'));print(f'Site disponível em http://localhost:{port}',flush=True);ThreadingHTTPServer(('0.0.0.0',port),Handler).serve_forever()
