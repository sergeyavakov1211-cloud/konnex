from __future__ import annotations

from pathlib import Path

from substrateinterface import Keypair


COUNT = 150
OUT_DIR = Path(__file__).resolve().parent / "data"
MNEMONIC_FILE = OUT_DIR / "wallets_polkadot.txt"
FULL_FILE = OUT_DIR / "wallets_polkadot_full.csv"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    with MNEMONIC_FILE.open("w", encoding="utf-8") as f_seed, FULL_FILE.open(
        "w", encoding="utf-8"
    ) as f_full:
        f_full.write("index,address,mnemonic\n")

        for i in range(1, COUNT + 1):
            mnemonic = Keypair.generate_mnemonic(words=12)
            kp = Keypair.create_from_mnemonic(mnemonic, ss58_format=42)
            address = kp.ss58_address

            f_seed.write(mnemonic + "\n")
            f_full.write(f"{i},{address},{mnemonic}\n")

    print(f"Done: generated {COUNT} wallets")
    print(f"Saved: {MNEMONIC_FILE}")
    print(f"Saved: {FULL_FILE}")


if __name__ == "__main__":
    main()
