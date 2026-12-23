FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server nmap netcat-openbsd iputils-ping iproute2 curl dnsutils \
      nano vim-tiny less file tree procps openssl ca-certificates telnet ftp \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && rm -f /etc/update-motd.d/* /etc/legal
COPY sshd_config /etc/ssh/sshd_config.d/lab.conf
COPY motd /etc/motd
COPY setup-lab-user.sh /usr/local/sbin/setup-lab-user
COPY entrypoint.sh /entrypoint.sh
RUN chmod 700 /usr/local/sbin/setup-lab-user /entrypoint.sh \
    && echo '*  hard  nproc  150' >> /etc/security/limits.conf \
    && echo '*  hard  maxlogins  6' >> /etc/security/limits.conf \
    && chmod 711 /home
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
