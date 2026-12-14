import 'package:dartssh2/src/ssh_algorithm.dart';

class SSHHostkeyType extends SSHAlgorithm {
  static const rsaSha1 = SSHHostkeyType._('ssh-rsa');
  static const rsaSha256 = SSHHostkeyType._('rsa-sha2-256');
  static const rsaSha512 = SSHHostkeyType._('rsa-sha2-512');
  static const ecdsa256 = SSHHostkeyType._('ecdsa-sha2-nistp256');
  static const ecdsa384 = SSHHostkeyType._('ecdsa-sha2-nistp384');
  static const ecdsa521 = SSHHostkeyType._('ecdsa-sha2-nistp521');
  static const ed25519 = SSHHostkeyType._('ssh-ed25519');

  // OpenSSH host certificates. Not in the defaults of [SSHAlgorithms]: a
  // server then presents a certificate only to clients that know which
  // certificate authority to trust, which SSHKnownHosts.hostKeyAlgorithms
  // asks for when a `@cert-authority` line names the host.
  static const ed25519Cert =
      SSHHostkeyType._('ssh-ed25519-cert-v01@openssh.com');
  static const rsaSha512Cert =
      SSHHostkeyType._('rsa-sha2-512-cert-v01@openssh.com');
  static const rsaSha256Cert =
      SSHHostkeyType._('rsa-sha2-256-cert-v01@openssh.com');
  static const ecdsa256Cert =
      SSHHostkeyType._('ecdsa-sha2-nistp256-cert-v01@openssh.com');
  static const ecdsa384Cert =
      SSHHostkeyType._('ecdsa-sha2-nistp384-cert-v01@openssh.com');
  static const ecdsa521Cert =
      SSHHostkeyType._('ecdsa-sha2-nistp521-cert-v01@openssh.com');

  const SSHHostkeyType._(this.name);

  /// The name of the algorithm. For example, `"ssh-rsa`"`.
  @override
  final String name;
}
