"""Exercise the real Headscale image with a disposable Certbot-style lineage."""

import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
import zlib


IP = "127.0.0.1"
RESTART = "TLS certificate changed; restarting Headscale"
REJECTED = "TLS update rejected:"


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def openssl(*args):
    return command("openssl", *args, stderr=subprocess.DEVNULL)


def wait_for(check, description, timeout=20):
    deadline = time.monotonic() + timeout
    last_eof = None
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except ssl.SSLEOFError as error:
            # Docker can accept TCP before Headscale is listening.
            last_eof = error
        time.sleep(0.1)
    raise AssertionError(f"Timed out: {description}") from last_eof


def issue(archive, ca, revision, ip=IP):
    cert = archive / f"fullchain{revision}.pem"
    key = archive / f"privkey{revision}.pem"
    csr = archive / "request.pem"
    extensions = archive / "extensions.cnf"
    extensions.write_text(f"subjectAltName=IP:{ip}\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", f"/CN={ip}", "-keyout", key, "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca.with_suffix(".key"),
            "-set_serial", str(revision), "-days", "1", "-extfile", extensions, "-out", cert)
    return ssl.PEM_cert_to_DER_cert(cert.read_text())


def link(live, name, revision):
    temporary = live / f".{name}.new"
    temporary.symlink_to(f"../../archive/{IP}/{name}{revision}.pem")
    temporary.replace(live / f"{name}.pem")


def peer_certificate(port, trust):
    try:
        with socket.create_connection((IP, port), timeout=1) as tcp:
            with trust.wrap_socket(tcp, server_hostname=IP) as tls_socket:
                return tls_socket.getpeercert(binary_form=True)
    except (ConnectionError, TimeoutError):
        return None


def run(image, root):
    suffix = uuid.uuid4().hex[:12]
    project = f"headscale-test-{suffix}"
    volume = f"{project}-certbot"
    source = root / "volume"
    live = source / "letsencrypt" / "live" / IP
    archive = source / "letsencrypt" / "archive" / IP
    live.mkdir(parents=True)
    archive.mkdir(parents=True)
    ca = root / "ca.pem"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=Headscale integration CA", "-days", "1",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", ca.with_suffix(".key"), "-out", ca)
    first = issue(archive, ca, 1)
    second = issue(archive, ca, 2)
    issue(archive, ca, 3, ip="192.0.2.1")
    for name in ("fullchain", "privkey"):
        link(live, name, 1)
        shutil.copyfile(archive / f"{name}2.pem", archive / f"{name}4.pem")
    config = root / "config"
    config.mkdir()
    (root / "data").mkdir()
    (config / "config.yaml").write_text("""
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
derp:
  server:
    enabled: true
    region_id: 999
    stun_listen_addr: "0.0.0.0:3478"
    private_key_path: /var/lib/headscale/derp_private.key
    automatically_add_embedded_derp_region: true
  urls: []
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
""")
    override = root / "compose-test.yaml"
    override.write_text(f"""
services:
  headscale:
    environment:
      SSL_CERT_FILE: /test-ca.pem
    ports: !override
      - "{IP}::8443/tcp"
      - "{IP}::3478/udp"
    volumes:
      - "{ca}:/test-ca.pem:ro"
volumes:
  certbot:
    name: {volume}
""")
    repo = Path(__file__).resolve().parents[1]
    compose = ["docker", "compose", "-p", project, "--env-file", str(repo / ".env.example"),
               "-f", str(repo / "compose.yaml"), "-f", str(override)]
    env = os.environ | {
        "HEADSCALE_IMAGE": image,
        "HEADSCALE_IP": IP,
        "HEADSCALE_SERVER_URL": f"https://{IP}:8443",
        "CERTBOT_CERT_PATH": f"/etc/letsencrypt/live/{IP}/fullchain.pem",
        "CERTBOT_KEY_PATH": f"/etc/letsencrypt/live/{IP}/privkey.pem",
        "HEADSCALE_CONFIG_DIR": str(config),
        "HEADSCALE_DATA_DIR": str(root / "data"),
    }

    def logs():
        return command(*compose, "logs", "--no-color", env=env, stderr=subprocess.STDOUT)

    command("docker", "volume", "create", "--opt", "type=none", "--opt", "o=bind",
            "--opt", f"device={source}", volume)
    try:
        version = command("docker", "run", "--rm", image, "version")
        assert "0.29.8" in version, version
        command(*compose, "up", "-d", "--pull", "never", env=env)
        container = command(*compose, "ps", "-aq", "headscale", env=env)
        port = int(command("docker", "port", container, "8443/tcp").rsplit(":", 1)[1])
        trust = ssl.create_default_context(cafile=str(ca))
        wait_for(lambda: peer_certificate(port, trust) == first, "first TLS certificate")
        stun_port = int(command("docker", "port", container, "3478/udp").rsplit(":", 1)[1])
        transaction = uuid.uuid4().bytes[:12]
        # Headscale's STUN parser requires Tailscale's SOFTWARE and a FINGERPRINT.
        request = bytes.fromhex("000100142112a442") + transaction + bytes.fromhex("80220008") + b"tailnode"
        fingerprint = (zlib.crc32(request) ^ 0x5354554E).to_bytes(4, "big")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.sendto(request + bytes.fromhex("80280004") + fingerprint, (IP, stun_port))
            response, _ = udp.recvfrom(1024)
        assert response[:2] == bytes.fromhex("0101") and response[8:20] == transaction

        command("docker", "exec", container, "/ko-app/headscale", "users", "create", "tls-test")

        link(live, "fullchain", 2)
        wait_for(lambda: logs().count(REJECTED) == 1, "mismatched renewal rejected")
        assert peer_certificate(port, trust) == first
        assert RESTART not in logs()

        link(live, "privkey", 2)
        wait_for(lambda: peer_certificate(port, trust) == second, "renewed TLS certificate")
        assert "tls-test" in command("docker", "exec", container, "/ko-app/headscale", "users", "list")
        assert logs().count("Headscale stopped") == 1

        link(live, "fullchain", 4)
        link(live, "privkey", 4)
        time.sleep(2)
        assert logs().count(RESTART) == 1, "identical certificate caused a restart"

        # Change only the archive targets so an unintended recheck would
        # find a different valid pair and restart Headscale.
        for name in ("fullchain", "privkey"):
            shutil.copyfile(archive / f"{name}1.pem", archive / f"{name}4.pem")
        (live / "README").write_text("Unrelated lineage file\n")
        time.sleep(2)
        assert logs().count(RESTART) == 1, "unrelated lineage file caused a restart"
        assert peer_certificate(port, trust) == second

        link(live, "fullchain", 3)
        link(live, "privkey", 3)
        wait_for(lambda: logs().count(REJECTED) == 2, "wrong IP rejected")
        assert peer_certificate(port, trust) == second
        assert logs().count(RESTART) == 1

        command(*compose, "stop", env=env)
        assert command("docker", "inspect", "-f", "{{.State.ExitCode}}", container) == "0"
        assert logs().count("Headscale stopped") == 2, "SIGTERM did not stop Headscale gracefully"

        invalid = subprocess.run(
            [*compose, "run", "--no-deps", "--rm", "headscale"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
        )
        assert invalid.returncode == 1 and "initial TLS pair:" in invalid.stdout, invalid.stdout
    except Exception:
        subprocess.run([*compose, "logs", "--no-color"], env=env, check=False)
        raise
    finally:
        subprocess.run([*compose, "down", "--remove-orphans"], env=env, capture_output=True, check=False)
        subprocess.run(["docker", "volume", "rm", volume], capture_output=True, check=False)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="headscale-test-") as directory:
        run(sys.argv[1] if len(sys.argv) > 1 else "headscale-tls:test", Path(directory))
    print("PASS: Compose volume mount, Headscale 0.29.8, STUN, TLS rotation, rejected pairs,"
          " unchanged pair, unrelated lineage file, persisted data, and SIGTERM")
