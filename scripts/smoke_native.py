"""Start the frozen program and verify its packaged UI over loopback."""
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def smoke(executable):
    with tempfile.TemporaryDirectory() as td:
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        process = subprocess.Popen([str(Path(executable).resolve()), 'ui', '--port', str(port), '--workspace', td],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError('Frozen UI exited before becoming ready')
                try:
                    connection = HTTPConnection('127.0.0.1', port, timeout=1)
                    connection.request('GET', '/api/health')
                    response = connection.getresponse()
                    if response.status == 200 and b'LOCAL_ONLY' in response.read():
                        break
                except (OSError, TimeoutError):
                    time.sleep(0.2)
                finally:
                    connection.close()
            else:
                raise RuntimeError('Frozen UI startup timed out')
            for path, expected in (('/', b'BatchSeal Practice'), ('/static/practice.js', b'client_slug'),
                                   ('/static/practice.css', b':root'), ('/legacy', b'Pre-Flight')):
                connection = HTTPConnection('127.0.0.1', port, timeout=5)
                connection.request('GET', path)
                response = connection.getresponse()
                assert response.status == 200 and expected in response.read(), path
                connection.close()
        finally:
            process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill();process.communicate()
    print('Frozen executable and bundled UI smoke passed')


if __name__ == '__main__':
    smoke(sys.argv[1])
