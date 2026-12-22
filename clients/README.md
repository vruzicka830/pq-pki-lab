# Client matrix

We test which TLS clients can connect to the lab's three nginx endpoints:

| Endpoint | Port | Certificates |
|----------|------|--------------|
| ecdsa    | 8442 | ECDSA P-256 leaf under a P-384 hierarchy |
| mldsa-a  | 8443 | ML-DSA-65 leaf under an ML-DSA-87 root |
| dual     | 8445 | both; nginx picks one for each client |

## Running

With the lab up and the PKI built, run `make clients`. The target runs two
scripts and merges their rows:

- `run-container.sh` runs in the client container, where openssl s_client,
  curl, and Python use OpenSSL 3.5; Go and Java use their own TLS code.
- `run-host.sh` runs on the host against the published ports, with the host's
  curl and Python (OpenSSL 3.0), Java, Chrome, and Firefox.

To run one side only, use `make clients-container` or `make clients-host`.

## Output

`results/clients.csv` has one row per client and endpoint. Each row gives the
client and its TLS library, whether the client connected, the negotiated group,
the server certificate's key type, and the error. Python, Java, and Firefox
cannot report the group, so `merge.py` takes the group from the nginx access
log, matched by the request id in the URL.

`results/client-offers.csv` lists the groups, key shares, and signature
algorithms each client offers. `hello.py` records them by accepting one
connection and decoding the ClientHello. Notice that the offers explain most
failures; in particular, a client that offers no ML-DSA signature algorithm
cannot use the mldsa-a endpoint, and nginx answers with a handshake_failure
alert.

Raw output, including Chrome's net logs and Firefox's HTTP logs, goes to
`captures/clients/`, which git ignores.

## How each client trusts the lab roots

- curl, Python, Go, and Java load the endpoint's root certificates and nothing
  else.
- Firefox runs headless with a "throwaway" profile whose NSS database trusts the
  lab roots so that Firefox validates the chain as it would for a real site. The
  snap Firefox can only open profiles under `~/snap/firefox/common`, so the
  profile goes there and is deleted afterward. If the host has no `certutil`,
  the script runs `certutil` in a container from the lab image.
- Chrome 159 found the lab roots in a throwaway NSS database but did not treat
  the roots as trusted. Hence, Chrome runs with
  `--ignore-certificate-errors-spki-list` set to the lab leaf keys, which makes
  Chrome skip chain validation. A Chrome row shows whether the TLS handshake
  works, including the server's ML-DSA signature in the handshake; however, the
  row does not show whether Chrome would accept an ML-DSA chain from a trusted
  root. A test with a tampered leaf signature confirmed that Chrome
  connects anyway under this flag.

The tests do not touch the user's own browser profiles, since Chrome gets its own
profile and `HOME` for every page load, and Firefox gets one throwaway profile
for the whole run.

## Checking Firefox by hand

1. Start Firefox with a new profile: run `firefox -P` and create a profile.
2. In Settings, Privacy & Security, View Certificates, Authorities, import
   `pki/ecdsa/root.crt` and `pki/mldsa-a/root.crt`, and trust them to
   identify websites.
3. Open https://localhost:8442/, https://localhost:8443/, and
   https://localhost:8445/. The page says "ok" on a connection. On a failure,
   the error page shows the error code.
