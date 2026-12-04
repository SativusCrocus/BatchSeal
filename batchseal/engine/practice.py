"""Multi-client isolated vault manager for BatchSeal Practice / Bureau tier (up to 25 isolated client salts)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List

from batchseal.crypto.keystore import save_encrypted_key
from batchseal.crypto.primitives import generate_keypair
from batchseal.engine.lockfile import PayeeLockfile


class PracticeVaultManager:
    """Manages isolated per-client lockfiles and distinct 256-bit org_hmac_key salts."""

    def __init__(self, root_dir: Path, max_clients: int = 25):
        self.root_dir = root_dir
        self.max_clients = max_clients
        self.index_path = root_dir / "practice_index.json"

    def _load_index(self) -> Dict[str, dict]:
        if not self.index_path.exists():
            return {}
        return json.loads(self.index_path.read_text(encoding="utf-8"))

    def _save_index(self, idx: Dict[str, dict]) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.index_path.write_text(json.dumps(idx, indent=2) + "\n", encoding="utf-8")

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
        idx = self._load_index()
        if client_slug in idx:
            raise ValueError(f"CLIENT_VAULT_ALREADY_EXISTS: {client_slug}")
        if len(idx) >= self.max_clients:
            raise ValueError(f"PRACTICE_TIER_LIMIT_REACHED: max {self.max_clients} isolated client vaults")

        cdir = self.root_dir / "clients" / client_slug
        cdir.mkdir(parents=True, exist_ok=True)
        m_priv, m_pub = generate_keypair()
        a_priv, a_pub = generate_keypair()
        r_priv, r_pub = generate_keypair()
        # Strictly unique per-client 256-bit HMAC salt prevents cross-client fingerprint correlation
        client_hmac_salt = os.urandom(32)

        save_encrypted_key(cdir / "maker.key.json", "MAKER", m_priv, maker_passphrase, org_hmac_key=client_hmac_salt)
        save_encrypted_key(cdir / "approver.key.json", "APPROVER", a_priv, approver_passphrase)
        save_encrypted_key(cdir / "admin_recovery.key.json", "ADMIN_RECOVERY", r_priv, admin_passphrase)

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
