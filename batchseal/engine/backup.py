"""Bounded, authenticated client backups. No archive extraction or raw payment files."""
import base64
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from batchseal.crypto.keystore import _derive_key

AAD = b"batchseal.backup.v1"
LIMIT = 8 * 1024 * 1024


def encrypt_backup(snapshot, passphrase):
    if len(passphrase) < 12:
        raise ValueError("BACKUP_PASSPHRASE_REQUIRES_12_CHARACTERS")
    raw = json.dumps(snapshot).encode()
    if len(raw) > LIMIT:
        raise ValueError("BACKUP_TOO_LARGE")
    salt, nonce = os.urandom(16), os.urandom(12)
    return AAD + salt + nonce + AESGCM(_derive_key(passphrase, salt)).encrypt(nonce, raw, AAD)


def decrypt_backup(raw, passphrase):
    if not raw.startswith(AAD) or len(raw) > LIMIT + 1024:
        raise ValueError("INVALID_BACKUP")
    n = len(AAD)
    salt, nonce, ciphertext = raw[n:n+16], raw[n+16:n+28], raw[n+28:]
    return json.loads(AESGCM(_derive_key(passphrase, salt)).decrypt(nonce, ciphertext, AAD))
