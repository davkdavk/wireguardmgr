#!/usr/bin/env python3
"""Generate and manage WireGuard client profiles. Designed around a WireGuard server running on an EdgeRouter X (or any Linux server)."""

import argparse
import base64
import ipaddress
import os
import secrets
import stat
import sys
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

# Defaults tuned for an EdgeRouterX WireGuard server
DEFAULT_SERVER_ENDPOINT = "changeme.example.com:51820"
DEFAULT_CLIENT_NETWORK = "10.13.37.0/24"
DEFAULT_DNS = "1.1.1.1"
DEFAULT_OUTPUT_DIR = Path("profiles")


# ---------------------------------------------------------------------------
# Key handling
# ---------------------------------------------------------------------------

def generate_keypair() -> tuple[str, str]:
    """Return (private_key_b64, public_key_b64) for a fresh X25519 key."""
    private = X25519PrivateKey.generate()
    private_bytes = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public = private.public_key()
    public_bytes = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    b64 = lambda b: base64.b64encode(b).decode()
    return b64(private_bytes), b64(public_bytes)


def validate_public_key(key_b64: str) -> bool:
    try:
        X25519PublicKey.from_public_bytes(base64.b64decode(key_b64))
        return True
    except (ValueError, InvalidKey, TypeError):
        return False


# ---------------------------------------------------------------------------
# Config parsing / state
# ---------------------------------------------------------------------------

def read_server_config(path: str) -> dict:
    config: dict = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(("#", ";", "[")) or "=" not in line:
                continue
            key, _, value = line.partition("=")
            config[key.strip()] = value.strip()
    return config


def load_assigned_ips(output_dir: Path) -> set[str]:
    """Scan existing profile .conf files for allocated client IPs."""
    assigned: set[str] = set()
    for conf in output_dir.glob("*.conf"):
        try:
            text = conf.read_text()
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("Address"):
                value = line.split("=", 1)[1].strip()
                ip, _, _ = value.partition("/")
                assigned.add(ip)
    return assigned


# ---------------------------------------------------------------------------
# Profile generation
# ---------------------------------------------------------------------------

def build_client_config(
    private_key: str,
    server_public_key: str,
    client_address: str,
    endpoint: str,
    allowed_ips: str,
    dns: str,
    persistent_keepalive: int | None,
) -> str:
    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {client_address}",
    ]
    if dns:
        lines.append(f"DNS = {dns}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {server_public_key}",
        f"Endpoint = {endpoint}",
        f"AllowedIPs = {allowed_ips}",
    ]
    if persistent_keepalive is not None:
        lines.append(f"PersistentKeepalive = {persistent_keepalive}")
    return "\n".join(lines) + "\n"


def save_config(path: Path, config: str) -> None:
    os.makedirs(path.parent, exist_ok=True)
    path.write_text(config)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def derive_server_params(server_config: Path | None, args) -> tuple[str, str, str]:
    """Return (server_public_key, endpoint, allowed_ips_network)."""
    server_public_key = args.server_public_key
    endpoint = args.endpoint
    network = args.network

    if server_config:
        cfg = read_server_config(server_config)
        server_public_key = server_public_key or cfg.get("PublicKey")
        if not endpoint:
            if "Endpoint" in cfg and ":" in cfg["Endpoint"]:
                host, _, port = cfg["Endpoint"].rpartition(":")
                if host:
                    endpoint = f"{host}:{port}"
            elif "Address" in cfg:
                # Server's own Address line, e.g. Address = 10.13.37.1/24
                network = cfg["Address"] if "/" in cfg["Address"] else network

    if not server_public_key:
        sys.exit("Error: --server-public-key is required (or pass a server config file).")
    if not validate_public_key(server_public_key):
        sys.exit("Error: server public key is not valid base64 X25519 key material.")
    if not endpoint:
        sys.exit("Error: --endpoint is required (host:port).")

    try:
        ipaddress.ip_network(network, strict=False)
    except ValueError:
        sys.exit(f"Error: invalid network for --network: {network}")

    return server_public_key, endpoint, network


def allocate_client_ip(assigned: set[str], network: str, exclude: list[str]) -> str:
    net = ipaddress.ip_network(network, strict=False)
    skip = assigned | set(exclude)
    for host in net.hosts():
        if str(host) not in skip:
            return str(host)
    sys.exit(f"Error: no free IP addresses left in {network}")


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_generate(args) -> None:
    server_public_key, endpoint, network = derive_server_params(
        args.server_config, args
    )

    out_dir = Path(args.output_dir)
    assigned = load_assigned_ips(out_dir)
    prefix_len = ipaddress.ip_network(network, strict=False).prefixlen

    # Reserve the server's own address (.1 by convention)
    reserved: list[str] = []
    if args.server_address:
        reserved.append(args.server_address)
    elif prefix_len < 33:
        net_addr = ipaddress.ip_network(network, strict=False)
        reserved.append(str(net_addr.network_address + 1))
    reserved.extend(a.strip() for a in (args.reserve or "").split(","))

    client_ip = allocate_client_ip(assigned, network, [r for r in reserved if r])
    client_address = f"{client_ip}/{prefix_len}"

    private_key, public_key = generate_keypair()

    config = build_client_config(
        private_key=private_key,
        server_public_key=server_public_key,
        client_address=client_address,
        endpoint=endpoint,
        allowed_ips=network,
        dns=args.dns,
        persistent_keepalive=args.keepalive,
    )

    name = args.name or f"client-{client_ip.replace('.', '-')}"
    out_path = out_dir / f"{name}.conf"
    save_config(out_path, config)

    print(f"Wrote {out_path}")
    print(f"  Client IP:      {client_ip}")
    print(f"  Client pubkey:  {public_key}")
    print(f"\nAdd this peer block on your EdgeRouter (interface wireguard0):")
    print(f"set interfaces wireguard wireguard0 peer {public_key}")
    print(f"set interfaces wireguard wireguard0 peer {public_key} allowed-ips {client_ip}/32")
    print("commit; save")

    if args.qr:
        try:
            import qrcode
        except ImportError:
            sys.exit("QR requested but the 'qrcode' package is not installed.")
        qr_path = out_dir / f"{name}.png"
        qrcode.make(config).save(qr_path)
        print(f"Wrote {qr_path}")


def cmd_list(args) -> None:
    out_dir = Path(args.output_dir)
    profiles = sorted(out_dir.glob("*.conf"))
    if not profiles:
        print("No profiles found in", out_dir)
        return
    for p in profiles:
        ip = ""
        pub = ""
        for line in p.read_text().splitlines():
            line = line.strip()
            if line.startswith("Address"):
                ip = line.split("=", 1)[1].strip().split("/")[0]
        print(f"{p.name:30s}  {ip}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="wgprofile",
        description="Manage WireGuard client profiles for an existing server.",
    )
    parser.add_argument(
        "--output-dir", default=str(DEFAULT_OUTPUT_DIR),
        help="Directory holding client profiles (default: ./profiles)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Create a new client profile")
    p_gen.add_argument("-n", "--name", help="Profile name (default: client-<ip>)")
    p_gen.add_argument(
        "-c", "--server-config",
        help="Path to an existing wireguard .conf to auto-read endpoint/keys",
    )
    p_gen.add_argument("--server-public-key", help="Server public key (base64)")
    p_gen.add_argument("--endpoint", help=f"Server endpoint host:port (default: {DEFAULT_SERVER_ENDPOINT})")
    p_gen.add_argument(
        "--network", default=DEFAULT_CLIENT_NETWORK,
        help=f"CIDR of the VPN network (default: {DEFAULT_CLIENT_NETWORK})",
    )
    p_gen.add_argument(
        "--dns", default=DEFAULT_DNS,
        help=f"DNS for the client, empty string for none (default: {DEFAULT_DNS})",
    )
    p_gen.add_argument(
        "--keepalive", type=int, default=None,
        help="PersistentKeepalive in seconds (recommended: 25 behind NAT)",
    )
    p_gen.add_argument("--qr", action="store_true", help="Also write a QR code PNG for the profile")
    p_gen.add_argument(
        "--server-address",
        help="The server's IP inside the VPN network (skipped during allocation)",
    )
    p_gen.add_argument(
        "--reserve",
        help="Comma-separated IPs to skip during allocation",
    )
    p_gen.set_defaults(func=cmd_generate)

    p_list = sub.add_parser("list", help="List existing profiles and their IPs")
    p_list.set_defaults(func=cmd_list)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()