#!/usr/bin/env python3
"""Run the installed Witness CLI against an isolated synthetic GitHub API by default."""
import argparse
import base64
import csv
import http.server
import json
import os
import re
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from urllib.parse import urlsplit


class DemoError(Exception):
    pass


def run(binary, args, env, expected=0):
    result = subprocess.run(
        [binary, *map(str, args)], env=env, capture_output=True, text=True, timeout=180
    )
    if result.returncode != expected:
        # Child diagnostics may contain private member IDs or source metadata.
        raise DemoError(f"{args[0]} returned {result.returncode}; expected {expected}; details suppressed")
    return result.stdout


def child_environment():
    # Never inherit provider credentials, network proxies, or custom trust implicitly.
    allowed = ("PATH", "HOME", "SYSTEMROOT", "TMPDIR", "LANG")
    return {name: os.environ[name] for name in allowed if name in os.environ}


@contextmanager
def synthetic_api(directory):
    cert, key = directory / "server.pem", directory / "server.key"
    root, root_key = directory / "root.pem", directory / "root.key"
    csr, extensions = directory / "server.csr", directory / "server.ext"
    extensions.write_text("subjectAltName=DNS:api.github.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    commands = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-keyout", str(root_key), "-out", str(root), "-subj", "/CN=Witness local demo CA"],
        ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(csr), "-subj", "/CN=api.github.com"],
        ["x509", "-req", "-in", str(csr), "-CA", str(root), "-CAkey", str(root_key),
         "-set_serial", "1", "-days", "1", "-out", str(cert), "-extfile", str(extensions)],
    ]
    for command in commands:
        subprocess.run(["openssl", *command], check=True, capture_output=True, timeout=30)
    key.chmod(0o600)
    root_key.chmod(0o600)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    ids = ["witness-demo/alpha", "witness-demo/beta", "witness-demo/gamma"]
    requests = []

    class GitHub(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            requests.append(self.path)
            if self.headers.get("Authorization") != "Bearer synthetic-demo-token":
                self.send_error(401)
                return
            if self.headers.get("X-GitHub-Api-Version") != "2022-11-28":
                self.send_error(400)
                return
            path = urlsplit(self.path)
            link = None
            if path.path == "/orgs/witness-demo/repos":
                start = 2 if "page=2" in path.query else 0
                selected = ids[start:] if start else ids[:2]
                value = [dict(full_name=name, archived=False, private=False, fork=False) for name in selected]
                if not start:
                    link = '<https://api.github.com/orgs/witness-demo/repos?page=2>; rel="next"'
            elif path.path == "/orgs/witness-demo":
                value = {"public_repos": len(ids), "total_private_repos": 0}
            else:
                self.send_error(404)
                return
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if link:
                self.send_header("Link", link)
            self.end_headers()
            self.wfile.write(body)

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_CONNECT(self):
            # This is a fixture server, never a forwarding proxy.
            if self.path != "api.github.com:443":
                self.send_error(403)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.flush()
            self.connection.settimeout(30)
            with tls.wrap_socket(self.connection, server_side=True) as connection:
                GitHub(connection, self.client_address, self.server)
            self.close_connection = True

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as server:
        server.daemon_threads = True
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        env = child_environment()
        roots = directory / "empty-ca-directory"
        roots.mkdir()
        env.update(HTTPS_PROXY=f"http://127.0.0.1:{server.server_port}", NO_PROXY="",
                   SSL_CERT_FILE=str(root), SSL_CERT_DIR=str(roots),
                   WITNESS_DEMO_TOKEN="synthetic-demo-token")
        try:
            yield env, ids
            if not any("page=2" in path for path in requests):
                raise DemoError("synthetic pagination was not exercised")
        finally:
            server.shutdown()
            worker.join(timeout=5)


def write_export(path, ids):
    with path.open("x", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Record"])
        writer.writerows([name] for name in ids)


def demonstrate(binary, directory, env, org, token_env, population, synthetic_ids=None):
    seed = directory / "demo.key"
    public = run(binary, ["keygen", "ed25519", "--out", seed], env).strip()
    print("keygen: exit 0 (new local Ed25519 key; key material omitted)")
    output = directory / "census"
    run(binary, ["census", "github", "--org", org, "--token-env", token_env,
                 "--signer", f"ed25519:{seed}", "--out", output], env)
    envelopes = list(output.glob("*.dsse.json"))
    if len(envelopes) != 1:
        raise DemoError("expected one new census envelope")
    envelope = envelopes[0]
    payload = json.loads(base64.b64decode(json.loads(envelope.read_text())["payload"]))
    predicate = payload["predicate"]
    print("census github: exit 0 (names, paths and raw inventory omitted)")
    print(f"asserted traversal_complete={predicate['traversal_complete']}; coverage={predicate['coverage']}")
    # Offline commands receive no token and no fixture proxy settings.
    offline = child_environment()
    run(binary, ["verify", envelope, "--public-key", public], offline)
    print("verify: exit 0 (signature and members verified offline)")
    if synthetic_ids is not None:
        population = directory / "matching.csv"
        write_export(population, synthetic_ids)
    run(binary, ["reconcile", "--census", envelope, "--population", population, "--format", "csv"], offline)
    print("reconcile matching CSV: exit 0")
    # Remove one distinct repository from the independently supplied matching CSV.
    with Path(population).open(newline="", encoding="utf-8-sig") as file:
        records = list(csv.DictReader(file))
    lower_ascii = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
    ids = sorted({row["Record"].translate(lower_ascii) for row in records})
    if not ids:
        raise DemoError("negative control requires at least one repository")
    negative = directory / "one-removed.csv"
    write_export(negative, ids[1:])
    run(binary, ["reconcile", "--census", envelope, "--population", negative, "--format", "csv"], offline, expected=1)
    print("reconcile one repository removed: exit 1 (expected; missing ID omitted)")
    print("Set comparison is not authentication; verification ran separately first.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--witness", default="witness", help="path to the built Witness executable")
    parser.add_argument("--org", help="explicit live organization; omitted means synthetic and offline")
    parser.add_argument("--token-env", help="dedicated, preauthorized read-only token environment variable for live mode")
    parser.add_argument("--population", type=Path, help="preauthorized auditor CSV export with a Record column for live mode")
    parser.add_argument("--out", type=Path, help="new private output directory required for live mode")
    args = parser.parse_args()
    binary = shutil.which(args.witness)
    if not binary:
        parser.error("Witness executable not found; build it first and pass --witness")
    binary = str(Path(binary).resolve())
    if args.org:
        if not all((args.token_env, args.population, args.out)):
            parser.error("live mode requires --token-env, --population and --out")
        reserved = {"PATH", "HOME", "SYSTEMROOT", "TMPDIR", "LANG", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"}
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.token_env) or args.token_env.upper() in reserved:
            parser.error("--token-env must name a dedicated credential variable, not a runtime setting")
        token = os.environ.get(args.token_env)
        if not token:
            parser.error("the explicitly selected token environment variable is empty")
        if not args.population.is_file():
            parser.error("the supplied export does not exist")
        args.out.mkdir(mode=0o700, parents=False, exist_ok=False)
        env = child_environment()
        env[args.token_env] = token
        print("LIVE MODE: sanitized output; caller is responsible for prior token/export authorization.")
        demonstrate(binary, args.out.resolve(), env, args.org, args.token_env, args.population.resolve())
        print("Private artifacts retained only in the explicitly selected local output directory.")
    else:
        if any((args.token_env, args.population, args.out)):
            parser.error("live options require --org; synthetic mode always uses temporary outputs")
        print("SYNTHETIC MODE: actual Witness CLI; loopback GitHub fixture; no external requests.")
        with tempfile.TemporaryDirectory(prefix="witness-demo-") as temp:
            directory = Path(temp)
            with synthetic_api(directory) as (env, ids):
                demonstrate(binary, directory, env, "witness-demo", "WITNESS_DEMO_TOKEN", None, ids)
        print("Temporary inventory, keys and child-local TLS trust removed.")


if __name__ == "__main__":
    try:
        main()
    except DemoError as error:
        raise SystemExit(f"demo failed: {error}")
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        # Intentionally do not print provider responses, export values, or token-bearing errors.
        raise SystemExit("demo failed; private diagnostics suppressed; check inputs and command exit statuses")
