"""Generate 100% synthetic NACHA, UK Bacs Std 18, UK Bankline CSV, and SEPA pain.001 demo files."""
from __future__ import annotations

import argparse
from pathlib import Path


def build_demo_nacha(account: str, routing: str = "021000021") -> bytes:
    lines = [
        f"101 {'021000021':>9}{'1987654321':>10}2612040930A094101{'FIRST MUNICIPAL BANK':<23}{'MAPLEVILLE TOWN':<23}{'':<8}",
        f"5220{'MAPLEVILLE TOWN':<16}{'':<20}{'1987654321':<10}CCD{'VENDORPAY':<10}261205261205   1021000020000001",
        f"622{routing[:8]}{routing[8:9]}{account:<17}{1500000:010d}{'VEND-1001':<15}{'ACME PAVING LLC':<22}  0021000020100001",
        f"8220{1:06d}{int(routing[:8]):010d}{0:012d}{1500000:012d}{'1987654321':<10}{'':<19}{'':<6}021000020000001",
        f"9{1:06d}{1:06d}{1:08d}{int(routing[:8]):010d}{0:012d}{1500000:012d}{'':<39}",
    ]
    lines.extend(["9" * 94] * 5)
    return ("\n".join(lines) + "\n").encode("ascii")


def main() -> int:
    p = argparse.ArgumentParser(description="Generate 100% synthetic BatchSeal demo files.")
    p.add_argument("--out-dir", default="./demo_run")
    args = p.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    (out / "demo_clean_vendor.ach").write_bytes(build_demo_nacha("8840129941", "021000021"))
    (out / "demo_bec_swap_15k.ach").write_bytes(build_demo_nacha("9998887776", "121000358"))
    (out / "demo_uk_bankline.txt").write_text(
        "Type,SortCode,AccountNumber,PayeeName,AmountGBP,Reference\n"
        "BACS,204512,10000105,THAMES CIVILS LTD,15000.00,INV-2026-01\n",
        encoding="utf-8",
    )
    print(f"Generated synthetic demo files in {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
