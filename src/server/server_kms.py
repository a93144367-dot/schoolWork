# server_kms.py
import sys
import os

# Add the parent directory (src) and project root to sys.path at the BEGINNING so they take priority
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'core')))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import socket, threading, struct, logging
from database_manager import DatabaseManager
from key_manager import KeyManager
from validation import validate_username, validate_password, normalize_username

logging.basicConfig(level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)


class Server:
    CMD_REGISTER       = 100
    CMD_LOGIN          = 101
    CMD_GET_PUBLIC_KEY = 102
    CMD_SAVE_KEY       = 103
    CMD_GET_KEY        = 104
    CMD_CHECK_USER     = 105   # בדיקת קיום משתמש (לשיתוף קבצים)
    CMD_LOG_SHARE      = 106   # רישום שיתוף במסד הנתונים

    def __init__(self, host='0.0.0.0', port=5555):
        self.host = host
        self.port = port
        self.key_manager = KeyManager()
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        key_path = os.path.join(project_root, 'data', 'server_private_key.pem')
        self.key_manager.load_or_create_rsa_keys(key_path)
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.active_clients = 0
        self.clients_lock = threading.Lock()

        try:
            self.server_socket.bind((host, port))
            self.server_socket.listen(50)
            print(f"[OK] KMS Server on {host}:{port}")
            print(f"[OK] RSA-2048 keys ready")
            print(f"[OK] Waiting for connections...\n")
        except Exception as e:
            logger.error(f"Server init failed: {e}"); raise

    def start(self):
        try:
            while True:
                client_sock, addr = self.server_socket.accept()
                with self.clients_lock:
                    self.active_clients += 1
                    n = self.active_clients
                logger.info(f"Connected: {addr} (total={n})")
                print(f"→ New connection from {addr[0]}:{addr[1]} (active={n})")
                t = threading.Thread(target=self.handle_client,
                                     args=(client_sock, addr), daemon=True)
                t.start()
        except KeyboardInterrupt:
            print(f"\n[OK] Server stopped")
        except Exception as e:
            logger.error(f"Server error: {e}")
        finally:
            self.server_socket.close()

    def handle_client(self, sock, addr):
        db = DatabaseManager()
        try:
            while True:
                hdr = self._recv_exact(sock, 4)
                if not hdr: break
                length = struct.unpack('!I', hdr)[0]
                cmd_b = self._recv_exact(sock, 4)
                if not cmd_b: break
                cmd = struct.unpack('!I', cmd_b)[0]
                dlen = length - 8
                data = self._recv_exact(sock, dlen) if dlen > 0 else b''
                if data is None and dlen > 0: break

                logger.info(f"CMD={cmd} from {addr[0]}")
                resp = self.process_command(cmd, data, db, addr[0])
                if isinstance(resp, str): resp = resp.encode('utf-8')
                elif not isinstance(resp, bytes): resp = b''
                self._send_response(sock, cmd, resp)

        except Exception as e:
            logger.error(f"handle_client {addr}: {e}")
        finally:
            with self.clients_lock:
                self.active_clients -= 1
                n = self.active_clients
            db.close()
            sock.close()
            logger.info(f"Disconnected: {addr} (active={n})")
            print(f"← Disconnected {addr[0]}:{addr[1]} (active={n})")

    def _recv_exact(self, sock, n):
        data = b''
        while len(data) < n:
            pkt = sock.recv(n - len(data))
            if not pkt: return None
            data += pkt
        return data

    def _send_response(self, sock, cmd, data):
        pkt = struct.pack('!I', len(data)+8) + struct.pack('!I', cmd) + data
        sock.sendall(pkt)

    def process_command(self, cmd, data, db, ip_address=None):
        try:
            if   cmd == self.CMD_REGISTER:       return self._handle_register(data, db)
            elif cmd == self.CMD_LOGIN:           return self._handle_login(data, db, ip_address)
            elif cmd == self.CMD_GET_PUBLIC_KEY:  return self._handle_get_public_key()
            elif cmd == self.CMD_SAVE_KEY:        return self._handle_save_key(data, db)
            elif cmd == self.CMD_GET_KEY:         return self._handle_get_key(data, db)
            elif cmd == self.CMD_CHECK_USER:      return self._handle_check_user(data, db)
            elif cmd == self.CMD_LOG_SHARE:       return self._handle_log_share(data, db)
            else:
                logger.warning(f"Unknown CMD: {cmd}")
                return b"Unknown command."
        except Exception as e:
            logger.error(f"process_command: {e}")
            return f"Server error: {e}".encode()

    def _handle_register(self, data, db):
        parts = data.decode('utf-8', errors='ignore').split('|', 1)
        if len(parts) != 2: return b"Invalid data format."
        username, password = normalize_username(parts[0]), parts[1]
        ok, msg = validate_username(username)
        if not ok:
            return msg.encode('utf-8')
        ok, msg = validate_password(password)
        if not ok:
            return msg.encode('utf-8')
        if db.add_user(username, password):
            logger.info(f"Registered: {username}")
            return b"Registration successful."
        return b"Username already exists."

    def _handle_login(self, data, db, ip_address=None):
        parts = data.decode('utf-8', errors='ignore').split('|', 1)
        if len(parts) != 2: return b"Invalid data format."
        username, password = normalize_username(parts[0]), parts[1]
        user = db.get_user_by_credentials(username, password)
        if user:
            uid, canonical_username = user
            logger.info(f"Login OK: {canonical_username} id={uid}")
            db.log_login(canonical_username, ip_address, user_id=uid, success=True)
            return f"{uid}|{canonical_username}".encode('utf-8')
        db.log_login(username, ip_address, success=False)
        return b"Invalid credentials."

    def _handle_get_public_key(self):
        return self.key_manager.get_public_key_pem()

    def _handle_save_key(self, data, db):
        parts = data.split(b'|', 2)
        if len(parts) not in (2, 3): return b"Invalid data format."
        try:
            uid = int(parts[0].decode('utf-8'))
        except ValueError:
            return b"Invalid user ID."
        if len(parts) == 3:
            file_name = parts[1].decode('utf-8', errors='ignore').strip() or None
            encrypted_key = parts[2]
        else:
            file_name = None
            encrypted_key = parts[1]
        if db.save_key(uid, encrypted_key, file_name=file_name):
            db.log_file_action(uid, "encrypt", file_name)
            return b"Key saved successfully."
        return b"Failed to save key."

    def _handle_get_key(self, data, db):
        if data.startswith(b'EMBEDDED|'):
            encrypted_aes_key = data[9:]
            try:
                aes_key = self.key_manager.decrypt_with_rsa(encrypted_aes_key)
                if len(aes_key) != 44:
                    return b"Invalid key length."
                return aes_key
            except Exception as e:
                logger.error(f"decrypt embedded: {e}")
                return b"Failed to decrypt embedded key."

        try:
            uid = int(data.decode('utf-8'))
        except ValueError:
            return b"Invalid user ID."

        enc_key = db.get_key(uid)
        if not enc_key:
            return b"No key found for this user."
        try:
            aes_key = self.key_manager.decrypt_with_rsa(enc_key)
            if len(aes_key) != 44:
                return b"Invalid key length."
            return aes_key
        except Exception as e:
            logger.error(f"decrypt key: {e}")
            return b"Failed to decrypt key."

    def _handle_check_user(self, data, db):
        """בדיקת קיום משתמש לשיתוף קבצים"""
        username = normalize_username(data.decode('utf-8', errors='ignore'))
        if not username: return b"NOT_FOUND"
        user = db.get_user_by_name(username)
        if not user:
            return b"NOT_FOUND"
        return f"EXISTS|{user[1]}".encode('utf-8')

    def _handle_log_share(self, data, db):
        parts = data.decode('utf-8', errors='ignore').split('|', 3)
        if len(parts) != 4:
            return b"Invalid data format."
        sender, recipient, file_name, status = [part.strip() for part in parts]
        if not sender or not recipient or not file_name:
            return b"Invalid data format."
        db.log_share(sender, recipient, file_name, status or "unknown")
        return b"Share logged."


if __name__ == "__main__":
    try:
        Server().start()
    except Exception as e:
        print(f"[ERROR] Fatal: {e}")
        print("[ERROR] Make sure port 5555 is free")
