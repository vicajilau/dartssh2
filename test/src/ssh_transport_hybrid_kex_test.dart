import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/kex/ml_kem.dart';
import 'package:dartssh2/src/message/msg_kex.dart';
import 'package:dartssh2/src/message/msg_kex_ecdh.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:test/test.dart';

/// The transport's side of `mlkem768x25519-sha256`, with the test playing
/// the server: it answers the client's KEXINIT, reads the C_INIT the client
/// sends, encapsulates to it, and checks that the session id the client
/// derives is the exchange hash with K hashed as a string.
void main() {
  test('derives the exchange hash with K hashed as a string', () async {
    const serverVersion = 'SSH-2.0-OpenSSH_10.0';
    final socket = _CaptureSSHSocket();
    final transport = SSHTransport(
      socket,
      algorithms: const SSHAlgorithms(kex: [SSHKexType.mlkem768x25519]),
      disableHostkeyVerification: true,
    );
    final hooks = transportTestHooks(transport);
    hooks.remoteVersion = serverVersion;

    final serverKexInit = SSH_Message_KexInit(
      kexAlgorithms: [SSHKexType.mlkem768x25519.name],
      serverHostKeyAlgorithms: [SSHHostkeyType.ed25519.name],
      encryptionClientToServer: [SSHCipherType.aes128ctr.name],
      encryptionServerToClient: [SSHCipherType.aes128ctr.name],
      macClientToServer: [SSHMacType.hmacSha256.name],
      macServerToClient: [SSHMacType.hmacSha256.name],
      compressionClientToServer: const ['none'],
      compressionServerToClient: const ['none'],
      firstKexPacketFollows: false,
    ).encode();
    await hooks.handleMessageKexInit(serverKexInit);

    // Written so far: the version line, the client's KEXINIT and its
    // SSH_MSG_KEX_ECDH_INIT carrying C_INIT.
    final clientKexInit = _payload(socket.packets[1]);
    final clientInit = SSH_Message_KexECDH_Init.decode(
      _payload(socket.packets[2]),
    ).ecdhPublicKey;
    expect(clientInit, hasLength(MLKem768.encapsulationKeyLength + 32));

    // The server's half of draft-ietf-sshm-mlkem-hybrid-kex. As a string
    // and as an mpint, K is encoded the same unless its top bit is set (the
    // mpint then gains a leading zero byte) or it starts with a zero byte
    // (the mpint drops it). Only such a K tells the two apart, so the server
    // here draws its randomness again until it gets one, about one try in
    // two.
    late Uint8List serverReply;
    late Uint8List secret;
    do {
      final encapsulation = MLKem768.encapsulate(
        Uint8List.sublistView(clientInit, 0, MLKem768.encapsulationKeyLength),
      );
      final serverX25519 = SSHKexX25519();
      serverReply = Uint8List.fromList(
        [...encapsulation.ciphertext, ...serverX25519.publicKey],
      );
      secret = SHA256Digest().process(Uint8List.fromList([
        ...encapsulation.sharedSecret,
        ...serverX25519.computeSharedKey(
          Uint8List.sublistView(clientInit, MLKem768.encapsulationKeyLength),
        ),
      ]));
    } while (secret.first < 0x80);

    // Host key verification is disabled, so any bytes will do.
    final hostKey = Uint8List.fromList(List.filled(51, 7));
    Uint8List exchangeHash(Uint8List encodedSecret) =>
        SSHKexUtils.computeExchangeHash(
          digest: SHA256Digest(),
          clientVersion: 'SSH-2.0-${transport.version}',
          serverVersion: serverVersion,
          clientKexInit: clientKexInit,
          serverKexInit: serverKexInit,
          hostKey: hostKey,
          clientPublicKey: clientInit,
          serverPublicKey: serverReply,
          encodedSecret: encodedSecret,
        );

    await hooks.handleMessageKexReply(
      (SSHMessageWriter()
            ..writeUint8(SSH_Message_KexECDH_Reply.messageId)
            ..writeString(hostKey)
            ..writeString(serverReply)
            ..writeString(Uint8List(4)))
          .takeBytes(),
    );

    expect(
      transport.sessionId,
      exchangeHash(SSHKexUtils.encodeStringSecret(secret)),
    );
    // The same K as an mpint gives a different hash, so the check above pins
    // down the encoding and not only the secret.
    final asMpint = BigInt.parse(
      secret.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
      radix: 16,
    );
    expect(
      transport.sessionId,
      isNot(exchangeHash(SSHKexUtils.encodeMpintSecret(asMpint))),
    );

    transport.close();
  });
}

/// The payload of a cleartext packet, without the framing of RFC 4253 §6.
Uint8List _payload(Uint8List packet) {
  final paddingLength = SSHPacket.readPaddingLength(packet);
  return Uint8List.sublistView(
    packet,
    SSHPacket.headerLength,
    packet.length - paddingLength,
  );
}

class _CaptureSSHSocket implements SSHSocket {
  final _input = StreamController<Uint8List>();
  final _done = Completer<void>();
  final packets = <Uint8List>[];

  @override
  Stream<Uint8List> get stream => _input.stream;

  @override
  StreamSink<List<int>> get sink => _CaptureSink(packets);

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
    await _input.close();
  }

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
    unawaited(_input.close());
  }

  @override
  Future<void> flush() async {}
}

class _CaptureSink implements StreamSink<List<int>> {
  _CaptureSink(this._packets);

  final List<Uint8List> _packets;

  @override
  void add(List<int> data) => _packets.add(Uint8List.fromList(data));

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final data in stream) {
      add(data);
    }
  }

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
