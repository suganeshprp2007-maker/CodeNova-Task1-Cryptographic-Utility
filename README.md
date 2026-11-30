# CodeNova Cybersecurity Internship — Task 1
## Cryptographic Hash & Key Derivation Utility

A Python command-line utility demonstrating SHA-256/SHA-512 hashing, secure salt generation, PBKDF2-HMAC-SHA256 key derivation, HMAC generation/verification, and file checksum verification.

### Requirements
- Python 3.10 or newer
- No third-party packages required

### Project structure
```text
codenova-task1-crypto-utility/
├── crypto_utility.py
├── README.md
└── tests/
    └── test_crypto_utility.py
```

### Run examples
```bash
python crypto_utility.py --help
python crypto_utility.py hash-text "CodeNova" --algorithm sha256
python crypto_utility.py hash-text "CodeNova" --algorithm sha512
python crypto_utility.py hash-file sample.txt --algorithm sha256
python crypto_utility.py salt --bytes 16
python crypto_utility.py derive --password "demo-password" --iterations 100000
python crypto_utility.py hmac --message "hello" --key "demo-secret"
python crypto_utility.py verify-hmac --message "hello" --key "demo-secret" --digest PASTE_DIGEST_HERE
python crypto_utility.py verify-file sample.txt --checksum PASTE_SHA256_HERE
```

Use demonstration values only. Do not put real passwords or production secrets in shell history.

### Run tests
From the project root:
```bash
python -m unittest discover -s tests -v
```

### Cryptographic concepts
- **SHA-256 and SHA-512:** SHA-2 cryptographic hash functions that produce fixed-length digests. A small input change produces a different digest. Hashing is one-way; it is not encryption.
- **Collision resistance:** It should be computationally infeasible to find two different inputs with the same digest. A hash is not a proof that collisions are mathematically impossible.
- **Salt:** A random, non-secret value added to a password before key derivation. Unique salts help prevent identical passwords from producing identical derived values and frustrate precomputed lookup tables. This project uses Python's `secrets` module.
- **PBKDF2:** A password-based key derivation function that applies repeated HMAC operations to make password guessing more expensive. Store the salt and iteration count alongside the derived result.
- **HMAC:** A keyed message authentication code used to verify message integrity and authenticity when both parties share a secret key. It is not encryption.
- **Checksum verification:** Recomputes a file digest and compares it with a trusted expected digest to detect accidental or malicious file changes. The expected checksum must come from a trusted source.

### Security notes
- This is an educational demonstration, not a password-storage service or a replacement for a vetted authentication system.
- Do not reuse salts; generate a fresh random salt for each derivation.
- Keep HMAC keys secret and distribute them through a secure channel.
- Use constant-time comparison (`hmac.compare_digest`) for verification.
- The PBKDF2 iteration count is configurable. Follow current platform/security guidance when deploying real systems.

### Acceptance mapping
| CodeNova requirement | Implementation |
|---|---|
| SHA-256 and SHA-512 for text/files | `hash-text`, `hash-file` |
| PBKDF2 with configurable salt/iterations | `derive` |
| Secure salt generation | `salt`, Python `secrets` |
| HMAC generation and verification | `hmac`, `verify-hmac` |
| File checksum verification | `verify-file` |
| Standard test vectors | `tests/test_crypto_utility.py` |

### License
For educational internship use. Add a license file if publishing under a specific open-source license.
