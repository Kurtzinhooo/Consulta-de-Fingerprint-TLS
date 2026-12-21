Inicialização e porta CLI:

python3 fingerprint_tls.py 8080


E teste de argumento inválido:
python3 fingerprint_tls.py abc && echo "falhou" || python3 fingerprint_tls.py abc


Validação de entrada na API (/api):

Testar [http://127.0.0.1:8000/api?host=...&porta=443]

(http://127.0.0.1:8000/api?host=...&porta=443) com host vazio, ..., -a.com ou porta=70000 -> deve retornar HTTP 400 com JSON de erro.

Testar [http://127.0.0.1:8000/api?host=example.com&porta=443]

(http://127.0.0.1:8000/api?host=example.com&porta=443) -> deve retornar HTTP 200 com fingerprint (64 hex chars), validade e verificado.

Substituição de pcs no link VLESS:

Testar links sem query (vless://id@host:443#tag), com pcs já existente (vless://id@host:443?security=tls&pcs=old#tag) e sem fragmento (vless://id@host:443?security=tls) para confirmar que pcs= fica único e o fragmento #tag é preservado.
