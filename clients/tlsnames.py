"""Names for TLS code points and key types.

The host's OpenSSL 3.0 can't name ML-DSA keys or the hybrid groups.
"""

import base64
import re

# TLS supported_groups code points (IANA "TLS Supported Groups").
GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

# TLS signature_algorithms code points (IANA "TLS SignatureScheme").
SIGALGS = {
    0x0401: "rsa_pkcs1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0201: "rsa_pkcs1_sha1",
    0x0203: "ecdsa_sha1",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    0x081A: "ecdsa_brainpoolP256r1tls13_sha256",
    0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
    0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
    0x0904: "mldsa44",
    0x0905: "mldsa65",
    0x0906: "mldsa87",
}


def is_grease(code):
    """GREASE values (RFC 8701) look like 0x?A?A with equal bytes."""
    return (code & 0x0F0F) == 0x0A0A and (code >> 8) == (code & 0xFF)


def group_name(code):
    if is_grease(code):
        return "GREASE"
    return GROUPS.get(code, f"0x{code:04x}")


def sigalg_name(code):
    if is_grease(code):
        return "GREASE"
    return SIGALGS.get(code, f"0x{code:04x}")


# Certificate key types, by the OID in subjectPublicKeyInfo.
KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}


def _tlv(data, pos):
    """Reads one DER element at pos. Returns (tag, content start, content end)."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    return tag, pos, pos + length


def _children(data, start, end):
    pos = start
    while pos < end:
        tag, cstart, cend = _tlv(data, pos)
        yield tag, cstart, cend
        pos = cend


def _oid(raw):
    first = raw[0]
    parts = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _spki(der):
    """Returns (start of the subjectPublicKeyInfo element, content start, content end)."""
    _, cstart, _ = _tlv(der, 0)  # Certificate
    _, tstart, tend = _tlv(der, cstart)  # tbsCertificate
    pos = tstart
    index = 0
    while pos < tend:
        tag, start, end = _tlv(der, pos)
        if index == 0 and tag == 0xA0:  # explicit version, not counted
            pos = end
            continue
        # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
        if index == 5:
            return pos, start, end
        index += 1
        pos = end
    raise ValueError("no subjectPublicKeyInfo")


def spki_sha256(der):
    """Returns base64(SHA-256(subjectPublicKeyInfo)), the form Chrome's SPKI flags use."""
    import hashlib

    element, _, end = _spki(der)
    return base64.b64encode(hashlib.sha256(der[element:end]).digest()).decode()


def describe_der(der):
    """Returns a short key description such as 'ML-DSA-65' or 'ECDSA P-256'."""
    _, sstart, send = _spki(der)
    _, astart, aend = _tlv(der, sstart)  # AlgorithmIdentifier
    alg = list(_children(der, astart, aend))
    oid = _oid(der[alg[0][1]:alg[0][2]])
    name = KEY_OIDS.get(oid, oid)
    if name == "ECDSA" and len(alg) > 1 and alg[1][0] == 0x06:
        curve = _oid(der[alg[1][1]:alg[1][2]])
        return f"ECDSA {CURVE_OIDS.get(curve, curve)}"
    if name == "RSA":
        _, bstart, bend = _tlv(der, alg[-1][2])  # BIT STRING with RSAPublicKey
        _, rstart, rend = _tlv(der, bstart + 1)  # skip the unused-bits byte
        _, mstart, mend = _tlv(der, rstart)  # modulus
        modulus = der[mstart:mend].lstrip(b"\x00")
        return f"RSA-{len(modulus) * 8}"
    return name


def first_pem_der(text):
    """Returns the DER bytes of the first PEM certificate in text, or None."""
    match = re.search(
        r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S
    )
    if not match:
        return None
    return base64.b64decode("".join(match.group(1).split()))


if __name__ == "__main__":
    import sys

    # Usage: tlsnames.py [--spki] < certificate
    # Reads a PEM certificate or base64 DER on stdin and prints its key type,
    # or with --spki every certificate's SPKI hash, one per line.
    data = sys.stdin.read()
    if "--spki" in sys.argv:
        blocks = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)
        for block in blocks:
            print(spki_sha256(first_pem_der(block)))
        sys.exit(0)
    der = first_pem_der(data)
    if der is None and data.strip():
        der = base64.b64decode("".join(data.split()))
    print(describe_der(der) if der else "")
