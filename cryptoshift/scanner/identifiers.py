"""Canonical identifiers accepted in algorithm-selection contexts."""
import re

JWT_ALGS = {prefix + bits for prefix in ("RS", "PS", "ES", "HS") for bits in ("256", "384", "512")}
JWT_ALGS.update(("EdDSA", "Ed25519", "Ed448", "none"))
ALGORITHMS = {a.upper(): a for a in (
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA", "X25519MLKEM768", "X25519", "Ed25519", "Ed448", "ECDSA",
    "CRYSTALS-Kyber", "CRYSTALS-Dilithium", "AES-256-GCM", "AES-GCM", "AES-CBC",
)}
ALGORITHMS.update({"MLKEM" + str(n): f"ML-KEM-{n}" for n in (512, 768, 1024)})
ALGORITHMS.update({"MLDSA" + str(n): f"ML-DSA-{n}" for n in (44, 65, 87)})
ALGORITHMS.update({"KYBER" + str(n): "CRYSTALS-Kyber" for n in (512, 768, 1024)})
ALGORITHMS.update({"DILITHIUM" + str(n): "CRYSTALS-Dilithium" for n in (2, 3, 5)})
ALGORITHMS["MLKEM768X25519-SHA256"] = "X25519MLKEM768"
for family in ("SHA2", "SHAKE"):
    for bits in (128, 192, 256):
        for mode in ("S", "F"):
            ALGORITHMS[f"SLH-DSA-{family}-{bits}{mode}"] = "SLH-DSA"


def inventory(value, emit, **where):
    for word in re.findall(r"[A-Za-z0-9_-]+", value):
        alg = ALGORITHMS.get(word.upper())
        if alg:
            purpose = ("key establishment" if any(x in alg.upper() for x in ("KEM", "25519ML", "KYBER"))
                       or alg == "X25519" else "encryption" if alg.startswith("AES") else "signing")
            emit("023", algorithm=alg, purpose=purpose, **where)


def jwt_algorithm(alg, emit, **where):
    if isinstance(alg, str) and alg in JWT_ALGS:
        emit("005", algorithm=alg, severity="HIGH" if alg == "none" else "INFO", **where)
