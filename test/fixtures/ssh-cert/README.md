Throwaway keys for the certificate tests. `user_ca.pub` is the user CA the test sshd trusts
(`tool/test-sshd`); its private half was deleted after signing. Each `id_*-cert.pub` is a user
certificate for principal `dartssh2`, valid forever. `id_other-cert.pub` certifies a key that
isn't here, and `id_ed25519-host-cert.pub` is a host certificate: both must be refused.
