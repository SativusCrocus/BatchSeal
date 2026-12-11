"""Multi-client isolated vault manager for BatchSeal Practice / Bureau tier (up to 25 isolated client salts)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Dict, List

from batchseal.crypto.keystore import save_encrypted_key
from batchseal.crypto.primitives import generate_keypair
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.storage import atomic_json, exclusive_lock, read_json


class PracticeVaultManager:
    """Manages isolated per-client lockfiles and distinct 256-bit org_hmac_key salts."""

    def __init__(self, root_dir: Path, max_clients: int = 25):
        self.root_dir = root_dir.resolve()
        self.max_clients = max_clients
        self.index_path = self.root_dir / "practice_index.json"

    def _load_index(self) -> Dict[str, dict]:
        if not self.index_path.exists():
            return {}
        return read_json(self.index_path)

    def _save_index(self, idx: Dict[str, dict]) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        atomic_json(self.index_path, idx)

    def list_clients(self) -> List[dict]:
        return list(self._load_index().values())

    def provision_client_vault(
        self,
        *,
        client_slug: str,
        client_name: str,
        maker_passphrase: str,
        approver_passphrase: str,
        admin_passphrase: str,
    ) -> dict:
        # A slug is a directory name, never a user-supplied filesystem path.
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", client_slug):
            raise ValueError("INVALID_CLIENT_SLUG: use 1-63 lowercase ASCII letters, digits or hyphens")
        if client_slug in {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}:
            raise ValueError("INVALID_CLIENT_SLUG: reserved device name")
        self.root_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with exclusive_lock(self.index_path):
            return self._provision_locked(client_slug, client_name, maker_passphrase, approver_passphrase, admin_passphrase)

    def _provision_locked(self, client_slug, client_name, maker_passphrase, approver_passphrase, admin_passphrase):
        if self.index_path.is_symlink():
            raise ValueError("UNSAFE_PRACTICE_INDEX")
        idx = self._load_index()
        if client_slug in idx:
            raise ValueError(f"CLIENT_VAULT_ALREADY_EXISTS: {client_slug}")
        if len(idx) >= self.max_clients:
            raise ValueError(f"PRACTICE_TIER_LIMIT_REACHED: max {self.max_clients} isolated client vaults")

        clients = self.root_dir / "clients"
        clients.mkdir(parents=True, exist_ok=True, mode=0o700)
        if clients.is_symlink() or clients.resolve().parent != self.root_dir.resolve():
            raise ValueError("UNSAFE_CLIENT_DIRECTORY")
        cdir = clients / client_slug
        # An existing directory (including a symlink or unindexed vault) must
        # never be reused or have its signing keys replaced.
        cdir.mkdir(mode=0o700, exist_ok=False)
        m_priv, m_pub = generate_keypair()
        a_priv, a_pub = generate_keypair()
        r_priv, r_pub = generate_keypair()
        # Strictly unique per-client 256-bit HMAC salt prevents cross-client fingerprint correlation
        client_hmac_salt = os.urandom(32)

        save_encrypted_key(cdir / "maker.key.json", "MAKER", m_priv, maker_passphrase, org_hmac_key=client_hmac_salt)
        save_encrypted_key(cdir / "approver.key.json", "APPROVER", a_priv, approver_passphrase)
        save_encrypted_key(cdir / "admin_recovery.key.json", "ADMIN_RECOVERY", r_priv, admin_passphrase, org_hmac_key=client_hmac_salt)

        lf = PayeeLockfile(client_name, client_hmac_salt, m_pub, a_pub, admin_recovery_pub=r_pub)
        lf.save(cdir / "payees.lock.json")

        meta = {
            "client_slug": client_slug,
            "client_name": client_name,
            "vault_dir": str(cdir),
            "lockfile": str(cdir / "payees.lock.json"),
            "maker_pubkey": m_pub,
            "approver_pubkey": a_pub,
        }
        idx[client_slug] = meta
        self._save_index(idx)
        return meta

    def client_directory(self, slug: str, *, allow_archived=False) -> Path:
        from batchseal.storage import contained_path
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", slug):
            raise ValueError("INVALID_CLIENT_SLUG")
        idx = self._load_index()
        if slug not in idx:
            raise ValueError("UNKNOWN_CLIENT")
        if idx[slug].get("archived") and not allow_archived:
            raise ValueError("CLIENT_ARCHIVED")
        return contained_path(self.root_dir.resolve(), "clients/" + slug)

    def archive_client(self, slug: str, confirmation: str, archived: bool = True):
        if confirmation != slug:
            raise ValueError("TYPE_CLIENT_SLUG_TO_CONFIRM")
        self.client_directory(slug, allow_archived=True)
        with exclusive_lock(self.index_path):
            idx = self._load_index()
            idx[slug]["archived"] = archived
            self._save_index(idx)
