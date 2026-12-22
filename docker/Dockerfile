# 26.04 has OpenSSL 3.5
FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssl ca-certificates nginx curl tcpdump iproute2 procps \
      python3 python3-matplotlib golang-go default-jdk-headless make libnss3-tools \
 && rm -rf /var/lib/apt/lists/*
