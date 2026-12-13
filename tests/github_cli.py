#!/usr/bin/env python3
"""Exercise access github through the real executable using only a loopback TLS fixture.
Requires Python 3 and openssl. Does not forward requests or modify system trust.
"""
import argparse
import base64
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--witness", required=True)
    binary = str(Path(parser.parse_args().witness).resolve())
    with tempfile.TemporaryDirectory(prefix="witness-access-cli-") as temporary:
        root = Path(temporary)
        ca, ca_key, cert, key, csr = [root / name for name in ("ca.pem", "ca.key", "cert.pem", "key.pem", "csr")]
        ext = root / "extensions"
        ext.write_text("subjectAltName=DNS:api.github.com\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        for args in [
            ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", str(ca_key), "-out", str(ca), "-subj", "/CN=Witness test CA"],
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", "/CN=api.github.com"],
            ["x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key), "-set_serial", "1", "-days", "1", "-out", str(cert), "-extfile", str(ext)],
        ]:
            subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=30)
        for path in (ca_key, key):
            path.chmod(0o600)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        paths = []

        class Fixture(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                paths.append(self.path)
                if self.headers.get("Authorization") != "Bearer synthetic-access-token":
                    self.send_error(401)
                    return
                path = urlsplit(self.path)
                link = None
                if path.path == "/orgs/example/installations":
                    value = {"total_count": 1, "installations": [{"id": 1, "app_slug": "example-app", "repository_selection": "selected"}]}
                elif path.path == "/user/installations/1/repositories":
                    second = "page=2" in path.query
                    value = {"total_count": 2, "repositories": [{"id": 2 if second else 1}]}
                    if not second:
                        link = '<https://api.github.com/user/installations/1/repositories?page=2>; rel="next"'
                else:
                    self.send_error(404)
                    return
                data = json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                if link:
                    self.send_header("Link", link)
                self.end_headers()
                self.wfile.write(data)

        class Proxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_CONNECT(self):
                if self.path != "api.github.com:443":
                    self.send_error(403)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.flush()
                self.connection.settimeout(20)
                with tls.wrap_socket(self.connection, server_side=True) as connection:
                    Fixture(connection, self.client_address, self.server)
                self.close_connection = True

        offline = {name: os.environ[name] for name in ("PATH", "HOME", "SYSTEMROOT", "TMPDIR", "LANG") if name in os.environ}

        def run(args, env):
            result = subprocess.run([binary, *map(str, args)], env=env, capture_output=True, text=True, timeout=90)
            if result.returncode:
                raise RuntimeError(f"synthetic {args[0]} exited {result.returncode}: {result.stderr}")
            return result.stdout.strip()

        public = run(["keygen", "ed25519", "--out", root / "seed"], offline)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as server:
            server.daemon_threads = True
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            trust = root / "empty-trust"
            trust.mkdir()
            env = dict(offline, HTTPS_PROXY=f"http://127.0.0.1:{server.server_port}", NO_PROXY="", SSL_CERT_FILE=str(ca), SSL_CERT_DIR=str(trust), WITNESS_TEST_TOKEN="synthetic-access-token")
            try:
                run(["access", "github", "--org", "example", "--app-slug", "example-app", "--token-env", "WITNESS_TEST_TOKEN", "--signer", f"ed25519:{root / 'seed'}", "--out", root / "out"], env)
            finally:
                server.shutdown()
                worker.join(timeout=5)
        envelope = next((root / "out").glob("*.dsse.json"))
        predicate = json.loads(base64.b64decode(json.loads(envelope.read_text())["payload"]))["predicate"]
        assert predicate["complete"] and predicate["github_installation"]["repositories_visible"] == 2
        assert predicate["github_installation"]["repository_selection"] == "selected"
        assert any("page=2" in path for path in paths)
        run(["verify", envelope, "--public-key", public], offline)
        run(["chain", "verify", root / "out"], offline)
        print("Synthetic actual CLI: keygen=0, access github=0, offline verify=0, chain verify=0; selected installation, two visible fixture repositories across two pages. No external requests, grants or system trust changes.")


if __name__ == "__main__":
    main()
