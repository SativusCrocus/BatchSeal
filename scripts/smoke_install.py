"""Installed package resource and loopback smoke test, runnable outside the source tree."""
from pathlib import Path
import tempfile
import threading
from http.client import HTTPConnection
from batchseal.desktop.server import create_local_server

with tempfile.TemporaryDirectory() as td:
    srv, port = create_local_server(0, Path(td))
    worker = threading.Thread(target=srv.serve_forever, daemon=True)
    worker.start()
    try:
        for path in ('/', '/static/practice.js', '/static/practice.css', '/legacy', '/api/health'):
            conn = HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request('GET', path)
            response = conn.getresponse()
            assert response.status == 200 and response.read(), path
            conn.close()
    finally:
        srv.shutdown();srv.server_close();worker.join(timeout=5)
print('Installed package and loopback resources passed')
