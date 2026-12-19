"""Generate Ed25519 keypairs for Token Authority and Revocation Service."""

from __future__ import annotations

import json
from shared.crypto import generate_ed25519_keypair


def main() -> None:
    ta_seed, ta_pub = generate_ed25519_keypair()
    rev_seed, rev_pub = generate_ed25519_keypair()
    print("# Add to .env (keep private seeds secret!):")
    print(f"TA_ACTIVE_KID=ta-key-1")
    print(f"TA_SIGNING_KEYS_JSON={json.dumps({'ta-key-1': ta_seed})}")
    print(f"REVOCATION_SIGNING_SEED_B64={rev_seed}")
    print(f"# Public keys:")
    print(f"# TA pub:  {ta_pub}")
    print(f"# REV pub: {rev_pub}")


if __name__ == "__main__":
    main()
