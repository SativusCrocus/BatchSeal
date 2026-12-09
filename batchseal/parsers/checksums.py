"""Rail-specific payment checksums, BYO UK modulus checking, and homoglyph normalization."""
from __future__ import annotations

from pathlib import Path
import re
from typing import List, Optional, Tuple
import unicodedata

SYNTHETIC_UK_MODULUS_TABLE: List[Tuple[int, int, str, List[int]]] = [
    (200000, 209999, "MOD11", [0, 0, 1, 2, 5, 3, 6, 4, 8, 7, 10, 9, 3, 1]),
    (400000, 409999, "MOD10", [0, 0, 0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]),
    (600000, 609999, "DBLAL", [2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1]),
]


def load_valacdos_table(path: Path) -> List[Tuple[int, int, str, List[int]]]:
    table: List[Tuple[int, int, str, List[int]]] = []
    for raw_line in path.read_text(encoding="ascii", errors="ignore").splitlines():
        parts = raw_line.split()
        if len(parts) < 17:
            continue
        try:
            start_sc, end_sc, algo = int(parts[0]), int(parts[1]), parts[2].upper()
            weights = [int(x) for x in parts[3:17]]
            if algo in ("MOD10", "MOD11", "DBLAL") and len(weights) == 14:
                table.append((start_sc, end_sc, algo, weights))
        except ValueError:
            continue
    return table


def valid_aba_routing(routing: str) -> bool:
    if not re.fullmatch(r"\d{9}", routing):
        return False
    d = [int(c) for c in routing]
    return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 == 0


def valid_iban(iban: str) -> bool:
    clean = re.sub(r"\s+", "", iban.strip().upper())
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", clean):
        return False
    rearranged = clean[4:] + clean[:4]
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1


def uk_modulus_check(
    sort_code: str,
    account_no: str,
    weight_table: Optional[List[Tuple[int, int, str, List[int]]]] = None,
) -> Tuple[bool, str]:
    sc = re.sub(r"\D", "", sort_code)
    ac = re.sub(r"\D", "", account_no)
    if len(sc) != 6 or len(ac) != 8:
        return False, "UK_STRUCTURAL_ERROR"
    if ac == "00000000" or sc == "000000":
        return False, "UK_ZERO_ACCOUNT_OR_SORTCODE"
    if not weight_table:
        return True, "STRUCTURAL_ONLY_NO_TABLE"
    sc_int = int(sc)
    digits = [int(ch) for ch in (sc + ac)]
    matched_rules = [r for r in weight_table if r[0] <= sc_int <= r[1]]
    if not matched_rules:
        return True, "UNLISTED_SORTCODE_STRUCTURAL_PASS"
    for _, _, algo, weights in matched_rules:
        if algo == "MOD11":
            rem = sum(d * w for d, w in zip(digits, weights)) % 11
            if rem != 0:
                return False, f"UK_MOD11_FAILED (rem={rem})"
        elif algo == "MOD10":
            rem = sum(d * w for d, w in zip(digits, weights)) % 10
            if rem != 0:
                return False, f"UK_MOD10_FAILED (rem={rem})"
        elif algo == "DBLAL":
            total = sum((d * w) // 10 + (d * w) % 10 for d, w in zip(digits, weights))
            if total % 10 != 0:
                return False, f"UK_DBLAL_FAILED (rem={total % 10})"
    return True, "MODULUS_PASS"


def valid_au_bsb(bsb: str) -> bool:
    return bool(re.fullmatch(r"\d{3}-\d{3}", bsb.strip()))


def valid_ca_institution_id(inst_id: str) -> bool:
    return bool(re.fullmatch(r"0\d{8}", inst_id.strip()))


CONFUSABLES = str.maketrans({
    "\u0410": "A", "\u0430": "A", "\u0412": "B", "\u0432": "B",
    "\u0421": "C", "\u0441": "C", "\u0415": "E", "\u0435": "E",
    "\u041D": "H", "\u043D": "H", "\u0406": "I", "\u0456": "I",
    "\u041A": "K", "\u043A": "K", "\u041C": "M", "\u043C": "M",
    "\u041E": "O", "\u043E": "O", "\u0420": "P", "\u0440": "P",
    "\u0422": "T", "\u0442": "T", "\u0425": "X", "\u0445": "X",
    "0": "O", "1": "I", "5": "S", "3": "E", "4": "A", "8": "B",
})


def name_skeleton(name: str) -> str:
    s = "".join(ch for ch in name if unicodedata.category(ch) not in ("Cf", "Cc"))
    s = unicodedata.normalize("NFKC", s).upper().translate(CONFUSABLES)
    s = re.sub(r"[^A-Z0-9\s]", "", s)
    suffixes = {"LLC", "INC", "CORP", "LTD", "CO", "LP", "LLP", "GMBH", "SARL", "BV", "PLC", "PTY"}
    return "".join(t for t in s.split() if t not in suffixes)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def near_name_distance(a: str, b: str, limit: int = 2) -> int:
    """Banded edit distance: return limit+1 for names outside the risk threshold."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = {j: j for j in range(min(len(b), limit) + 1)}
    for i, ca in enumerate(a, 1):
        current = {0: i} if i <= limit else {}
        for j in range(max(1, i - limit), min(len(b), i + limit) + 1):
            current[j] = min(previous.get(j, limit + 1) + 1,
                             current.get(j - 1, limit + 1) + 1,
                             previous.get(j - 1, limit + 1) + (ca != b[j - 1]))
        if not current or min(current.values()) > limit:
            return limit + 1
        previous = current
    return previous.get(len(b), limit + 1)
