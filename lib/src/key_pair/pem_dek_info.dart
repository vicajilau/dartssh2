import 'package:dartssh2/src/key_pair/pkcs1_rsa_key_pair.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_pem.dart';

/// Parses the `DEK-Info` header of a legacy PEM key, if it has one, reporting
/// a malformed header as [SSHKeyDecodeError] like any other malformed key.
RsaKeyPairDEKInfo? decodeDekInfoHeader(SSHPem pem) {
  final header = pem.headers['DEK-Info'];
  if (header == null) return null;
  try {
    return RsaKeyPairDEKInfo.parse(header);
  } on FormatException catch (e) {
    throw SSHKeyDecodeError('Invalid DEK-Info header', e);
  }
}
