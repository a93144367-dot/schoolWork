import sys
import subprocess
import importlib.util
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS_FILE = PROJECT_ROOT / "Setup_Files" / "requirements.txt"
LOCAL_DEPS = PROJECT_ROOT / ".kms_deps"
if LOCAL_DEPS.exists():
    sys.path.insert(0, str(LOCAL_DEPS))


def ensure_requirements():
    if importlib.util.find_spec("cryptography"):
        return
    print("Installing missing package: cryptography")
    try:
        subprocess.check_call([
            sys.executable,
            "-m",
            "pip",
            "install",
            "--target",
            str(LOCAL_DEPS),
            "-r",
            str(REQUIREMENTS_FILE),
        ])
    except Exception as exc:
        raise SystemExit(
            "Missing dependency: cryptography. Run: python -m pip install -r Setup_Files/requirements.txt"
        ) from exc
    sys.path.insert(0, str(LOCAL_DEPS))


ensure_requirements()
for folder in ("src/core", "src/server", "src"):
    sys.path.insert(0, str(PROJECT_ROOT / folder))

from server_kms import Server


if __name__ == "__main__":
    Server().start()
