#!/usr/bin/env python3
"""Consulta de Fingerprint TLS - roda local, sem dependências externas.

Uso:  python3 fingerprint_tls.py        (depois abra http://127.0.0.1:8000)
"""
import hashlib
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST_OK = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def consultar(host, sni, porta):
    sni = sni or host

    def conectar(ctx):
        with socket.create_connection((host, porta), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=sni) as t:
                return t.getpeercert(binary_form=True), t.getpeercert()

    validade = None
    verificado = True
    try:
        der, info = conectar(ssl.create_default_context())
        if info.get("notAfter"):
            ts = ssl.cert_time_to_seconds(info["notAfter"])
            validade = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%m/%Y")
    except ssl.SSLCertVerificationError:
        # Certificado não validado pelo sistema: ainda dá para pegar o fingerprint
        verificado = False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        der, _ = conectar(ctx)

    return {
        "fingerprint": hashlib.sha256(der).hexdigest(),
        "validade": validade,
        "verificado": verificado,
    }


PAGINA = """<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Consulta de Fingerprint TLS</title>
<style>
 body{font-family:system-ui,sans-serif;background:#f4f5f9;margin:0;padding:16px;color:#1b1d2e}
 .card{max-width:560px;margin:auto;background:#fff;border-radius:20px;padding:20px}
 h1{font-size:1.4rem;text-align:center;margin:0 0 16px}
 label{display:block;font-size:.8rem;color:#667;margin:12px 0 4px}
 input,textarea{width:100%;box-sizing:border-box;padding:12px;border:1px solid #ccd;border-radius:12px;font-size:1rem}
 textarea{font-family:monospace;font-size:.85rem}
 button{width:100%;padding:12px;margin-top:12px;border:0;border-radius:12px;background:#1b1d2e;color:#fff;font-size:1rem}
 button.sec{background:#fff;color:#1b1d2e;border:1px solid #ccd}
 .box{margin-top:16px;padding:14px;border:1px solid #e1e3ee;border-radius:14px;display:none}
 code{word-break:break-all;font-size:.9rem}
 .erro{color:#b00020}
</style></head><body><div class="card">
<h1>Consulta de Fingerprint TLS</h1>
<label>Endereço (onde conectar)</label>
<input id="host" placeholder="kurtzconnect.azion.app">
<label>SNI (opcional, vazio = igual ao endereço)</label>
<input id="sni" placeholder="ex.: app.tim.com.br">
<label>Host (domínio da sua aplicação, opcional, vazio = igual ao endereço)</label>
<input id="hostp" placeholder="ex.: kurtzconnect.azion.app">
<label>Porta</label>
<input id="porta" value="443" inputmode="numeric">
<label>UUID (opcional, vazio = mantém o UUID do link)</label>
<input id="uuid" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" autocapitalize="off" spellcheck="false">
<label>Link VLESS (opcional): UUID, endereço, porta, SNI, host e pcs do link serão substituídos pelos valores acima</label>
<textarea id="link" rows="3" placeholder="vless://UUID@...#nome"></textarea>
<button id="go">Consultar</button>

<div class="box" id="res">
 <div id="val"></div>
 <p><b>Fingerprint SHA-256</b><br><code id="fp"></code></p>
 <button class="sec" id="cfp">Copiar Fingerprint</button>
 <div id="linkbox" style="display:none">
  <p><b>Link com pcs</b><br><code id="out"></code></p>
  <button class="sec" id="clink">Copiar Link</button>
 </div>
</div>
<p class="erro" id="erro"></p>
</div>
<script>
const $ = id => document.getElementById(id);
function setParam(partes, chave, valor){
  const i = partes.findIndex(p => p.split('=')[0] === chave);
  const novo = chave + '=' + valor;
  if (i >= 0) partes[i] = novo; else partes.push(novo);
}
function montarLink(link, v){
  const m = link.match(/^vless:\\/\\/([^@]+)@(\\[[^\\]]+\\]|[^:?#\\/]+)(?::(\\d+))?(?:\\?([^#]*))?(#.*)?$/);
  if (!m) return null;
  const partes = m[4] ? m[4].split('&').filter(Boolean) : [];
  setParam(partes, 'sni', encodeURIComponent(v.sni));
  setParam(partes, 'host', encodeURIComponent(v.host));
  setParam(partes, 'pcs', v.fp);
  return 'vless://' + (v.uuid || m[1]) + '@' + v.endereco + ':' + v.porta + '?' + partes.join('&') + (m[5] || '');
}
async function copiar(txt, btn){
  try { await navigator.clipboard.writeText(txt); } catch(e) {
    const t = document.createElement('textarea'); t.value = txt; document.body.appendChild(t);
    t.select(); document.execCommand('copy'); t.remove();
  }
  const antigo = btn.textContent; btn.textContent = 'Copiado!';
  setTimeout(() => btn.textContent = antigo, 1200);
}
$('go').onclick = async () => {
  $('erro').textContent = ''; $('res').style.display = 'none';
  const endereco = $('host').value.trim();
  const sni = $('sni').value.trim() || endereco;
  const hostp = $('hostp').value.trim() || endereco;
  const porta = $('porta').value.trim() || '443';
  const uuid = $('uuid').value.trim();
  if (uuid && !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(uuid)) {
    $('erro').textContent = 'UUID inválido: use o formato xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx';
    return;
  }
  const q = new URLSearchParams({host: endereco, sni: $('sni').value.trim(), porta: porta});
  try {
    const r = await fetch('/api?' + q);
    const d = await r.json();
    if (!r.ok) throw new Error(d.erro || 'Erro na consulta');
    const link = $('link').value.trim();
    let novo = '';
    if (link) {
      novo = montarLink(link, {uuid, endereco, porta, sni, host: hostp, fp: d.fingerprint});
      if (!novo) throw new Error('Link VLESS inválido: deve começar com vless://UUID@...');
    }
    $('fp').textContent = d.fingerprint;
    $('val').textContent = d.validade ? 'Validade: ' + d.validade : (d.verificado ? '' : 'Certificado não validado pelo sistema (validade indisponível)');
    $('linkbox').style.display = link ? 'block' : 'none';
    $('out').textContent = novo;
    $('res').style.display = 'block';
  } catch(e) { $('erro').textContent = e.message; }
};
$('cfp').onclick = e => copiar($('fp').textContent, e.target);
$('clink').onclick = e => copiar($('out').textContent, e.target);
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def _enviar(self, codigo, corpo, tipo):
        dados = corpo.encode()
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            return self._enviar(200, PAGINA, "text/html; charset=utf-8")
        if url.path == "/api":
            q = parse_qs(url.query)
            host = q.get("host", [""])[0]
            sni = q.get("sni", [""])[0]
            try:
                porta = int(q.get("porta", ["443"])[0] or 443)
            except ValueError:
                porta = 0
            if not HOST_OK.match(host) or (sni and not HOST_OK.match(sni)) or not 0 < porta < 65536:
                return self._enviar(400, json.dumps({"erro": "Endereço, SNI ou porta inválidos"}), "application/json")
            try:
                resultado = consultar(host, sni, porta)
                return self._enviar(200, json.dumps(resultado), "application/json")
            except Exception as e:
                return self._enviar(502, json.dumps({"erro": f"Falha ao conectar: {e}"}), "application/json")
        self._enviar(404, "não encontrado", "text/plain")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    porta = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"Abra http://127.0.0.1:{porta}  (Ctrl+C para sair)")
    ThreadingHTTPServer(("127.0.0.1", porta), Handler).serve_forever()
