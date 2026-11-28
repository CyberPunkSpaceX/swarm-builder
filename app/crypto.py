"""Encrypt SSH secrets at rest with a master key read from a Docker secret file."""
import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken

_fernet = None


def init(master_key_file, fallback_dir):
    """Load the master key. If no secret file is mounted, create one next to the DB
    so a dev box still works. In production mount a Docker secret instead."""
    global _fernet
    raw = None
    if master_key_file and os.path.exists(master_key_file):
        with open(master_key_file, "rb") as fh:
            raw = fh.read().strip()
    else:
        path = os.path.join(fallback_dir, "master.key")
        if not os.path.exists(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.urlsafe_b64encode(os.urandom(32)))
        with open(path, "rb") as fh:
            raw = fh.read().strip()
    # Accept any string; derive a proper Fernet key from it.
    key = base64.urlsafe_b64encode(hashlib.sha256(raw).digest())
    _fernet = Fernet(key)


def encrypt(text):
    if not text:
        return ""
    return _fernet.encrypt(text.encode()).decode()


def decrypt(token):
    if not token:
        return ""
    try:
        return _fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        return ""
