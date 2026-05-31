# Windows workstation/fileserver emulation — services SMB/RDP
# Ces CVEs n'existent que dans le kernel Windows et sont impossibles
# a reproduire dans un container Linux. On les declare via OCI LABELs.
FROM alpine:3.15

LABEL org.opencontainers.vuln.CVE-2020-0796="SMBGhost:Windows SMBv3 compression:declared"
LABEL org.opencontainers.vuln.CVE-2021-34527="PrintNightmare:Windows Print Spooler:declared"

CMD ["echo", "windows-stub placeholder — scan only"]
