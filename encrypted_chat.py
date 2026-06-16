import argparse
import os
import socket
import struct
import threading
from dataclasses import dataclass
from datetime import datetime
from getpass import getpass
from typing import List, Optional

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
except ModuleNotFoundError as exc:
    raise SystemExit(
        "Missing dependency: cryptography. Install it with `pip install cryptography` and retry."
    ) from exc

DEFAULT_PORT = 65432
MESSAGE_HEADER = 4
KDF_SALT = b"encrypted-chat-app-v1"
KDF_ITERS = 250_000
DEFAULT_LOG_FILE = "chat.log"


def derive_key(password: str) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=KDF_SALT,
        iterations=KDF_ITERS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_message(key: bytes, plaintext: str) -> bytes:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce + ciphertext


def decrypt_message(key: bytes, payload: bytes) -> str:
    aesgcm = AESGCM(key)
    nonce = payload[:12]
    ciphertext = payload[12:]
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def send_packet(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack("!I", len(data)) + data)


def receive_packet(sock: socket.socket) -> Optional[bytes]:
    header = sock.recv(MESSAGE_HEADER)
    if not header or len(header) < MESSAGE_HEADER:
        return None
    length = struct.unpack("!I", header)[0]
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            return None
        payload += chunk
    return payload


def log_event(log_file: str, event: str) -> None:
    timestamp = datetime.now().isoformat(sep=" ", timespec="seconds")
    with open(log_file, "a", encoding="utf-8") as handle:
        handle.write(f"{timestamp} EVENT: {event}\n")


def log_message(log_file: str, message: str) -> None:
    timestamp = datetime.now().isoformat(sep=" ", timespec="seconds")
    with open(log_file, "a", encoding="utf-8") as handle:
        handle.write(f"{timestamp} MESSAGE: {message}\n")


@dataclass
class ClientConnection:
    sock: socket.socket
    address: str


def receive_loop(sock: socket.socket, key: bytes, peer_name: str) -> None:
    while True:
        packet = receive_packet(sock)
        if packet is None:
            print("Connection closed by peer.")
            break
        try:
            message = decrypt_message(key, packet)
        except Exception:
            print("Failed to decrypt incoming message.")
            continue
        print(f"\r[{peer_name}] {message}\n> ", end="", flush=True)


def send_loop(sock: socket.socket, key: bytes, username: str) -> None:
    while True:
        try:
            line = input("> ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line.lower() in {"/quit", "/exit"}:
            break
        packet = encrypt_message(key, f"{username}: {line}")
        send_packet(sock, packet)
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def broadcast_packet(sender: socket.socket, packet: bytes, clients: List[ClientConnection]) -> None:
    for client in clients[:]:
        if client.sock is sender:
            continue
        try:
            send_packet(client.sock, packet)
        except OSError:
            try:
                client.sock.close()
            except OSError:
                pass
            clients.remove(client)


def handle_client_connection(
    conn: socket.socket,
    addr: tuple[str, int],
    key: bytes,
    clients: List[ClientConnection],
    clients_lock: threading.Lock,
    log_file: str,
) -> None:
    client_address = f"{addr[0]}:{addr[1]}"
    print(f"Client connected: {client_address}")
    log_event(log_file, f"Client connected: {client_address}")

    with clients_lock:
        clients.append(ClientConnection(sock=conn, address=client_address))

    try:
        while True:
            packet = receive_packet(conn)
            if packet is None:
                break
            try:
                message = decrypt_message(key, packet)
            except Exception:
                print(f"Failed to decrypt message from {client_address}.")
                continue
            print(f"[{client_address}] {message}")
            log_message(log_file, f"{client_address} {message}")
            with clients_lock:
                broadcast_packet(conn, packet, clients)
    finally:
        with clients_lock:
            clients[:] = [client for client in clients if client.sock is not conn]
        try:
            conn.close()
        except OSError:
            pass
        print(f"Client disconnected: {client_address}")
        log_event(log_file, f"Client disconnected: {client_address}")


def run_server(host: str, port: int, password: str, username: str, log_file: str) -> None:
    key = derive_key(password)
    clients: List[ClientConnection] = []
    clients_lock = threading.Lock()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((host, port))
        server_sock.listen()
        print(f"Server listening on {host}:{port}. Waiting for clients...")
        log_event(log_file, f"Server started on {host}:{port}")

        try:
            while True:
                conn, addr = server_sock.accept()
                client_thread = threading.Thread(
                    target=handle_client_connection,
                    args=(conn, addr, key, clients, clients_lock, log_file),
                    daemon=True,
                )
                client_thread.start()
        except KeyboardInterrupt:
            print("Server shutting down.")
            log_event(log_file, "Server shutting down")


def run_client(host: str, port: int, password: str, username: str) -> None:
    key = derive_key(password)
    with socket.create_connection((host, port)) as conn:
        print(f"Connected to {host}:{port}")
        receiver = threading.Thread(
            target=receive_loop,
            args=(conn, key, f"{host}:{port}"),
            daemon=True,
        )
        receiver.start()
        send_loop(conn, key, username)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Encrypted chat app using AES-GCM for secure messaging."
    )
    subparsers = parser.add_subparsers(dest="mode", required=True)

    server_parser = subparsers.add_parser("server", help="Run as chat server")
    server_parser.add_argument("--host", default="0.0.0.0", help="Host to bind")
    server_parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to listen on")
    server_parser.add_argument("--name", default="Server", help="Your chat name")
    server_parser.add_argument(
        "--log-file",
        default=DEFAULT_LOG_FILE,
        help="Path to append chat event and message logs",
    )

    client_parser = subparsers.add_parser("client", help="Run as chat client")
    client_parser.add_argument("--host", default="127.0.0.1", help="Server host to connect to")
    client_parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Server port")
    client_parser.add_argument("--name", default="Client", help="Your chat name")

    return parser.parse_args()


def main() -> None:
    args = parse_args()
    password = getpass("Shared passphrase: ")
    if not password:
        raise SystemExit("A shared passphrase is required.")

    if args.mode == "server":
        run_server(args.host, args.port, password, args.name, args.log_file)
    else:
        run_client(args.host, args.port, password, args.name)


if __name__ == "__main__":
    main()
