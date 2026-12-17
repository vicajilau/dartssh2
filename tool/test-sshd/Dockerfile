# The OpenSSH server the interop tests run against.
#
# Built here rather than pulled from a general purpose image so the offered
# algorithms are known exactly. When a test fails, that leaves only one
# explanation: this client got the algorithm wrong.
FROM alpine:3.22

RUN apk add --no-cache openssh-server openssh-sftp-server socat \
    && ssh-keygen -A \
    && adduser -D -s /bin/sh dartssh2 \
    && echo 'dartssh2:dartssh2-test-password' | chpasswd \
    && adduser -D -s /bin/sh dartssh2-nopty \
    && echo 'dartssh2-nopty:dartssh2-test-password' | chpasswd

COPY sshd_config /etc/ssh/sshd_config
# The user CA for the certificate tests (test/fixtures/ssh-cert).
COPY user_ca.pub /etc/ssh/user_ca.pub

# Host certificates for the host keys generated above, for the names the
# tests connect to, signed by a host CA made here: its private half never
# leaves this step, and the tests read /etc/ssh/host_ca.pub from the container
# (test/src/integration/openssh_host_certificate_test.dart).
RUN ssh-keygen -q -t ed25519 -N '' -C 'dartssh2 test host CA' -f /tmp/host_ca \
    && for key in ed25519 rsa ecdsa; do \
        ssh-keygen -q -s /tmp/host_ca -h -I dartssh2-test-host \
            -n 127.0.0.1,localhost "/etc/ssh/ssh_host_${key}_key.pub"; \
    done \
    && mv /tmp/host_ca.pub /etc/ssh/host_ca.pub \
    && rm /tmp/host_ca

EXPOSE 2222

CMD ["/usr/sbin/sshd", "-D", "-e"]
