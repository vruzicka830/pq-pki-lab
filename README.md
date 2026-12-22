# pq-pki-lab

This is a small test version of the certificate system an organization would run for
its own servers (i.e., a private PKI); we use ML-DSA certificates and
hybrid X25519MLKEM768 key exchange. We find that the main cost of ML-DSA is size; in
particular, most of the ML-DSA configurations outgrew TCP's initial window, which
added a round trip to every handshake. Full results are in the
[report](report/report.pdf).

## Running the lab

The lab needs make and Docker with the compose plugin.

```
make up pki                       # start the containers and issue certificates
make lifecycle-test nginx-check   # test renewal, revocation, and each port
make bench                        # about 30 minutes
make clients                      # see clients/README.md
make clean                        # delete the containers, keys, certificates, and captures
```
