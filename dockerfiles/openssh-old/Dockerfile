# OpenSSH 7.4 sur Ubuntu 18.04 — Trivy detectera CVE-2016-6210
FROM ubuntu:18.04

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir /run/sshd

EXPOSE 22
CMD ["echo", "openssh-old placeholder — scan only"]
