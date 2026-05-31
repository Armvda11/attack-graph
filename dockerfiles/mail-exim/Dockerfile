# Exim 4.89 sur Debian Stretch — Trivy detectera CVE-2019-10149
FROM debian:stretch

# Stretch est archivee, on pointe vers archive.debian.org
RUN echo 'deb http://archive.debian.org/debian stretch main' > /etc/apt/sources.list \
 && echo 'deb http://archive.debian.org/debian-security stretch/updates main' >> /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends exim4 \
 && rm -rf /var/lib/apt/lists/*

# Exim 4.89 est vulnérable a CVE-2019-10149 upstream (Debian patche, declare via LABEL)
LABEL org.opencontainers.vuln.CVE-2019-10149="RemoteCodeExecution:Exim MTA heap overflow in deliver_message():declared"

EXPOSE 25 143
CMD ["echo", "mail-exim placeholder — scan only"]
