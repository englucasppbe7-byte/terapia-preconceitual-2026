#!/usr/bin/env python3
"""Servidor de votação com PostgreSQL persistente (Render)."""
import os, json, secrets, hashlib, hmac
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import psycopg

ROOT = Path(__file__).resolve().parent
N, C = 20, 6
URL = os.environ.get('DATABASE_URL', '')
ADMIN = os.environ.get('ADMIN_PASSWORD', '')
CODES = [x.strip() for x in os.environ.get('VOTING_CODES', '').split(',') if x.strip()]

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def connect():
    return psycopg.connect(URL, connect_timeout=10)

def initialize():
    if not URL or len(ADMIN) < 12 or len(CODES) != C or len(set(CODES)) != C or any(not 12 <= len(c) <= 100 for c in CODES):
        raise SystemExit('Configure DATABASE_URL, ADMIN_PASSWORD (12+ caracteres) e VOTING_CODES (6 códigos distintos de 12 a 100 caracteres).')
    with connect() as db:
        db.execute('CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, used BOOLEAN NOT NULL DEFAULT FALSE)')
        db.execute('CREATE TABLE IF NOT EXISTS ballots (id TEXT PRIMARY KEY, votes TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        db.execute("INSERT INTO settings VALUES ('closed','0') ON CONFLICT DO NOTHING")
        db.execute("SELECT value FROM settings WHERE key='closed' FOR UPDATE")
        existing = {r[0] for r in db.execute('SELECT hash FROM tokens')}
        expected = {digest(x) for x in CODES}
        if not existing:
            for code in CODES:
                db.execute('INSERT INTO tokens(hash) VALUES (%s)', (digest(code),))
        elif existing != expected:
            raise SystemExit('Os códigos não correspondem aos já cadastrados. Restaure VOTING_CODES original.')
    print('PostgreSQL conectado. Votação persistente inicializada.', flush=True)

def closed(db, lock=False):
    sql = "SELECT value FROM settings WHERE key='closed'" + (' FOR UPDATE' if lock else '')
    return db.execute(sql).fetchone()[0] == '1'

def authorized(p):
    return isinstance(p, str) and hmac.compare_digest(digest(p), digest(ADMIN))

class Handler(BaseHTTPRequestHandler):
    def send(self, status, data, ctype='application/json; charset=utf-8'):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ('/', '/index.html'):
            self.send(200, (ROOT/'index.html').read_bytes(), 'text/html; charset=utf-8')
        else:
            self.send(404, {'error':'Não encontrado.'})

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length','0'))
            if not 0 < length <= 12000:
                raise ValueError()
            d = json.loads(self.rfile.read(length))
            if not isinstance(d,dict):
                raise ValueError()
        except (ValueError, UnicodeError):
            self.send(400, {'error':'Solicitação inválida.'}); return
        path = urlsplit(self.path).path
        try:
            with connect() as db:
                if path in ('/api/check','/api/vote'):
                    t = d.get('token')
                    if not isinstance(t,str) or len(t)>100:
                        self.send(400, {'error':'Código inválido.'}); return
                    if closed(db, lock=path=='/api/vote'):
                        self.send(403, {'error':'A votação está encerrada.'}); return
                    row = db.execute('SELECT used FROM tokens WHERE hash=%s', (digest(t),)).fetchone()
                    if row is None:
                        self.send(403, {'error':'Código inválido.'}); return
                    if row[0]:
                        self.send(409, {'error':'Este código já foi utilizado.'}); return
                    if path=='/api/check':
                        self.send(200, {'ok':True}); return
                    votes = d.get('votes')
                    if not isinstance(votes,list) or len(votes)!=N or any(type(v)!=int or not -1<=v<C for v in votes):
                        self.send(400, {'error':'Cédula inválida.'}); return
                    changed = db.execute('UPDATE tokens SET used=TRUE WHERE hash=%s AND used=FALSE', (digest(t),)).rowcount
                    if changed != 1:
                        self.send(409, {'error':'Este código já foi utilizado.'}); return
                    db.execute('INSERT INTO ballots(id,votes) VALUES (%s,%s)', (secrets.token_hex(24),json.dumps(votes)))
                    db.commit()
                    self.send(200, {'ok':True}); return
                if path not in ('/api/results','/api/status'):
                    self.send(404, {'error':'Não encontrado.'}); return
                if not authorized(d.get('password')):
                    self.send(403, {'error':'Senha inválida.'}); return
                if path=='/api/status':
                    if type(d.get('closed')) is not bool:
                        self.send(400, {'error':'Estado inválido.'}); return
                    db.execute("UPDATE settings SET value=%s WHERE key='closed'", ('1' if d['closed'] else '0',))
                    db.commit()
                    self.send(200, {'ok':True}); return
                state = closed(db, lock=True)
                ballots = [json.loads(r[0]) for r in db.execute('SELECT votes FROM ballots')]
                cats = [{'counts':[sum(v[i]==j for v in ballots) for j in range(C)], 'abstentions':sum(v[i]==-1 for v in ballots)} for i in range(N)]
                self.send(200, {'total':len(ballots), 'categories':cats, 'closed':state})
        except Exception as e:
            print('Erro interno:',type(e).__name__,flush=True)
            self.send(500, {'error':'Falha no servidor. Tente novamente.'})

    def log_message(self,*args):
        pass

if __name__=='__main__':
    initialize()
    port=int(os.environ.get('PORT','8000'))
    print(f'Site disponível na porta {port}',flush=True)
    ThreadingHTTPServer(('0.0.0.0',port),Handler).serve_forever()
