# Samba 4.9.x (AD DC) — Trivy detectera CVE-2020-1472 (Zerologon)
# Buster contient Samba 4.9.5 (< 4.10.18, vulnerable a Zerologon)
FROM debian:buster

# Buster est archivee, on pointe vers archive.debian.org
RUN echo 'deb http://archive.debian.org/debian buster main' > /etc/apt/sources.list \
 && echo 'deb http://archive.debian.org/debian-security buster/updates main' >> /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends samba \
 && rm -rf /var/lib/apt/lists/*

# CVE Windows-only non detectable par Trivy
LABEL org.opencontainers.vuln.CVE-2021-42278="noPac:sAMAccountName Spoofing:declared"

EXPOSE 389 636 88 445 53
CMD ["echo", "samba-dc placeholder — scan only"]
