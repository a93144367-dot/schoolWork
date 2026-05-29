import sqlite3, hashlib, base64, logging, threading, os
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class DatabaseManager:
    _lock = threading.Lock()

    def __init__(self, db_name=None):
        if db_name is None:
            project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            db_name = os.path.join(project_root, 'data', 'kms_database.db')
        try:
            db_dir = os.path.dirname(os.path.abspath(db_name))
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)
            self.conn = sqlite3.connect(db_name, check_same_thread=False, timeout=30.0)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.cursor = self.conn.cursor()
            self.create_tables()
        except sqlite3.Error as e:
            logger.error(f"DB init error: {e}")
            raise

    def create_tables(self):
        with self._lock:
            try:
                self.cursor.execute('''CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
                self.cursor.execute('''CREATE TABLE IF NOT EXISTS keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    file_name TEXT,
                    encrypted_key BLOB NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id))''')
                self.cursor.execute('''CREATE TABLE IF NOT EXISTS login_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT NOT NULL,
                    success INTEGER NOT NULL DEFAULT 1,
                    login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id))''')
                self.cursor.execute('''CREATE TABLE IF NOT EXISTS share_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_user_id INTEGER,
                    recipient_user_id INTEGER,
                    sender_username TEXT NOT NULL,
                    recipient_username TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    shared_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (sender_user_id) REFERENCES users(id),
                    FOREIGN KEY (recipient_user_id) REFERENCES users(id))''')
                self.cursor.execute('''CREATE TABLE IF NOT EXISTS file_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT,
                    action TEXT NOT NULL,
                    file_name TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id))''')

                self._ensure_column('keys', 'file_name', 'file_name TEXT')
                self._ensure_column('login_logs', 'user_id', 'user_id INTEGER')
                self._ensure_column('login_logs', 'success', 'success INTEGER NOT NULL DEFAULT 1')

                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_user_id ON keys(user_id)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_keys_file_name ON keys(file_name)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_username ON users(username)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_login_logs_username ON login_logs(username)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_login_logs_time ON login_logs(login_time)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_share_sender ON share_logs(sender_username)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_share_recipient ON share_logs(recipient_username)')
                self.cursor.execute('CREATE INDEX IF NOT EXISTS idx_file_logs_user ON file_logs(user_id)')

                self.conn.commit()
            except sqlite3.Error as e:
                logger.error(f"create_tables error: {e}")
                raise

    def _ensure_column(self, table_name, column_name, column_definition):
        self.cursor.execute(f"PRAGMA table_info({table_name})")
        columns = {row[1] for row in self.cursor.fetchall()}
        if column_name not in columns:
            self.cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_definition}")

    def add_user(self, username, password):
        username = (username or '').strip()
        if not username or not password:
            return False
        ph = hashlib.sha256(password.encode('utf-8')).hexdigest()
        with self._lock:
            try:
                self.cursor.execute("INSERT INTO users (username, password_hash) VALUES (?,?)", (username, ph))
                self.conn.commit()
                logger.info(f"User added: {username}")
                return True
            except sqlite3.IntegrityError:
                logger.warning(f"Username exists: {username}")
                return False
            except sqlite3.Error as e:
                logger.error(f"add_user error: {e}")
                return False

    def verify_user(self, username, password):
        user = self.get_user_by_credentials(username, password)
        return user[0] if user else None

    def get_user_by_credentials(self, username, password):
        if not username or not password:
            return None
        ph = hashlib.sha256(password.encode('utf-8')).hexdigest()
        with self._lock:
            try:
                self.cursor.execute(
                    "SELECT id, username FROM users WHERE username=? COLLATE NOCASE AND password_hash=?",
                    (username.strip(), ph)
                )
                result = self.cursor.fetchone()
                if result:
                    logger.info(f"Auth OK: {result[1]} (id={result[0]})")
                    return result
                else:
                    logger.warning(f"Auth FAIL: {username}")
                    return None
            except sqlite3.Error as e:
                logger.error(f"get_user_by_credentials error: {e}")
                return None

    def get_user_id_by_name(self, username):
        user = self.get_user_by_name(username)
        return user[0] if user else None

    def get_user_by_name(self, username):
        if not username:
            return None
        with self._lock:
            try:
                self.cursor.execute("SELECT id, username FROM users WHERE username=? COLLATE NOCASE", (username.strip(),))
                return self.cursor.fetchone()
            except sqlite3.Error as e:
                logger.error(f"get_user_id error: {e}")
                return None

    def get_username_by_id(self, user_id):
        if not user_id:
            return None
        with self._lock:
            try:
                self.cursor.execute("SELECT username FROM users WHERE id=?", (user_id,))
                result = self.cursor.fetchone()
                return result[0] if result else None
            except sqlite3.Error as e:
                logger.error(f"get_username_by_id error: {e}")
                return None

    def save_key(self, user_id, encrypted_key, file_name=None):
        if not user_id or not encrypted_key:
            return False
        with self._lock:
            try:
                encoded = base64.b64encode(encrypted_key).decode('ascii')
                self.cursor.execute(
                    "INSERT INTO keys (user_id, file_name, encrypted_key) VALUES (?,?,?)",
                    (user_id, file_name, encoded)
                )
                self.conn.commit()
                return True
            except sqlite3.Error as e:
                logger.error(f"save_key error: {e}")
                return False

    def get_key(self, user_id):
        if not user_id:
            return None
        with self._lock:
            try:
                self.cursor.execute("SELECT encrypted_key FROM keys WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,))
                result = self.cursor.fetchone()
                if result:
                    return base64.b64decode(result[0])
                return None
            except sqlite3.Error as e:
                logger.error(f"get_key error: {e}")
                return None

    def log_login(self, username, ip_address=None, user_id=None, success=True):
        if not username:
            return False
        with self._lock:
            try:
                self.cursor.execute(
                    "INSERT INTO login_logs (user_id, username, success, ip_address) VALUES (?,?,?,?)",
                    (user_id, username, 1 if success else 0, ip_address)
                )
                self.conn.commit()
                logger.info(f"Login logged for: {username} success={success}")
                return True
            except sqlite3.Error as e:
                logger.error(f"log_login error: {e}")
                return False

    def log_share(self, sender_username, recipient_username, file_name, status):
        if not sender_username or not recipient_username or not file_name:
            return False
        sender = self.get_user_by_name(sender_username)
        recipient = self.get_user_by_name(recipient_username)
        with self._lock:
            try:
                self.cursor.execute(
                    '''INSERT INTO share_logs
                       (sender_user_id, recipient_user_id, sender_username, recipient_username, file_name, status)
                       VALUES (?,?,?,?,?,?)''',
                    (
                        sender[0] if sender else None,
                        recipient[0] if recipient else None,
                        sender_username,
                        recipient_username,
                        file_name,
                        status
                    )
                )
                self.conn.commit()
                return True
            except sqlite3.Error as e:
                logger.error(f"log_share error: {e}")
                return False

    def log_file_action(self, user_id, action, file_name=None):
        if not action:
            return False
        username = self.get_username_by_id(user_id)
        with self._lock:
            try:
                self.cursor.execute(
                    "INSERT INTO file_logs (user_id, username, action, file_name) VALUES (?,?,?,?)",
                    (user_id, username, action, file_name)
                )
                self.conn.commit()
                return True
            except sqlite3.Error as e:
                logger.error(f"log_file_action error: {e}")
                return False

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass
