# MD=default because ML-DSA signs the message itself, not a digest

PROFILES="rsa ecdsa mldsa-a mldsa-b"

if [ -n "${PROFILE:-}" ]; then
case "$PROFILE" in
  rsa)
    ROOT_ALG=RSA-4096;  ROOT_MD=sha256
    ISSUING_ALG=RSA-2048; ISSUING_MD=sha256
    LEAF_ALG=RSA-2048;  PORT=8441 ;;
  ecdsa)
    ROOT_ALG=P-384;     ROOT_MD=sha384
    ISSUING_ALG=P-384;  ISSUING_MD=sha384
    LEAF_ALG=P-256;     PORT=8442 ;;
  mldsa-a)
    ROOT_ALG=ML-DSA-87; ROOT_MD=default
    ISSUING_ALG=ML-DSA-65; ISSUING_MD=default
    LEAF_ALG=ML-DSA-65; PORT=8443 ;;
  mldsa-b)
    ROOT_ALG=ML-DSA-65; ROOT_MD=default
    ISSUING_ALG=ML-DSA-65; ISSUING_MD=default
    LEAF_ALG=ML-DSA-44; PORT=8444 ;;
  *)
    echo "unknown profile '${PROFILE:-}': use one of $PROFILES" >&2
    return 1 2>/dev/null || exit 1 ;;
esac
fi
