import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/message/msg_kex.dart';
import 'package:dartssh2/src/message/msg_kex_dh.dart';
import 'package:dartssh2/src/message/msg_kex_ecdh.dart';
import 'package:dartssh2/src/message/msg_request.dart';
import 'package:dartssh2/src/message/msg_service.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/openssh_chacha20_poly1305.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

void main() {
  // What the server does out of order, then the message that is refused and the
  // one that was due.
  final outOfOrder = <String, (void Function(_Server), int, int)>{
    'a second reply': (
      (server) => server
        ..reply()
        ..repeatReply(),
      31,
      21
    ),
    'a second reply after NEWKEYS': (
      (server) => server
        ..reply()
        ..newKeys()
        ..repeatReply(),
      31,
      20
    ),
    'a reply of a group exchange': (
      (server) => server.send(Uint8List.fromList([33])),
      33,
      31
    ),
    'a second KEXINIT': (
      (server) => server
        ..answer = ((_) {})
        ..kexInit(),
      20,
      31
    ),
    'a second KEXINIT after the reply': (
      (server) => server
        ..answer = ((_) {})
        ..reply()
        ..kexInit(),
      20,
      21
    ),
    'NEWKEYS before the reply': (
      (server) => server.send(SSH_Message_NewKeys().encode()),
      21,
      31
    ),
    'a second NEWKEYS': (
      (server) => server
        ..reply()
        ..newKeys()
        ..send(SSH_Message_NewKeys().encode()),
      21,
      20
    ),
  };

  for (final cipher in [
    SSHCipherType.chacha20poly1305,
    SSHCipherType.aes256gcm,
  ]) {
    for (final strict in [true, false]) {
      group(
          '${cipher.name}${strict ? ' with' : ' without'} strict key exchange:',
          () {
        for (final MapEntry(key: name, value: (answer, refused, due))
            in outOfOrder.entries) {
          test('$name ends the connection', () async {
            final server = _Server(cipher, strict: strict)..answer = answer;
            final client = server.connect();
            await _expectEnd(client, refused, due);
            expect(server.newKeysReceived, lessThanOrEqualTo(1));
          });

          test('$name ends the connection at a rekey', () async {
            final server = _Server(cipher, strict: strict);
            final client = server.connect();
            await client.ping();
            server
              ..answer = answer
              ..kexInit();
            await _expectEnd(client, refused, due);
            expect(server.newKeysReceived, lessThanOrEqualTo(2));
          });
        }

        test('a second reply ends it although the host key callback waits',
            () async {
          final server = _Server(cipher, strict: strict)
            ..answer = outOfOrder['a second reply']!.$1;
          final verified = Completer<bool>();
          final client =
              server.connect(onVerifyHostKey: (_, __) => verified.future);
          await pumpEventQueue();
          expect(server.newKeysReceived, 0);
          verified.complete(true);
          await _expectEnd(client, 31, 21);
          expect(server.newKeysReceived, 1);
        });

        test('a reply ends it when no exchange is under way', () async {
          final server = _Server(cipher, strict: strict);
          final client = server.connect();
          await client.ping();
          server.repeatReply();
          await _expectEnd(client, 31, 20);
          expect(server.newKeysReceived, 1);
        });

        test('takes new keys during a transfer from the server, then ours',
            () => _transfer(_Server(cipher, strict: strict)));
      }, testOn: cipher == SSHCipherType.chacha20poly1305 ? 'vm' : null);
    }
  }

  group('a group exchange', () {
    const cipher = SSHCipherType.aes256gcm;
    const kex = SSHKexType.dhGexSha256;

    test('takes new keys during a transfer from the server, then ours',
        () => _transfer(_Server(cipher, kex: kex)));

    test('ends the connection at a second group', () async {
      final server = _Server(cipher, kex: kex)
        ..answerGroup = (server) => server
          ..group()
          ..group();
      await _expectEnd(server.connect(), 31, 33);
    });

    test('ends the connection at a second reply', () async {
      final server = _Server(cipher, kex: kex)
        ..answer = (server) => server
          ..reply()
          ..repeatReply();
      await _expectEnd(server.connect(), 33, 21);
      expect(server.newKeysReceived, 1);
    });
  });
}

Future<void> _expectEnd(SSHClient client, int refused, int due) => expectLater(
      client.done,
      throwsA(isA<SSHHandshakeError>().having(
        (error) => error.message,
        'message',
        'Unexpected key exchange message $refused, expected $due',
      )),
    );

/// Data both ways while the server begins one exchange after another, then
/// exchanges that the client begins, and all of it again.
Future<void> _transfer(_Server server) async {
  server
    ..rekeyEvery = 100000
    ..toStream = 1000000;
  final client = server.connect();
  final upload = _Server.pattern(300000);

  for (final transfer in [1, 2]) {
    final session = await client.execute('stream');
    session.stdin.add(upload);
    final download = BytesBuilder();
    await session.stdout.forEach(download.add);
    expect(download.takeBytes(), _Server.pattern(1000000));
    while (server.received.length < upload.length) {
      await client.ping();
    }
    expect(server.received.takeBytes(), upload);

    final before = server.exchanges;
    expect(before, greaterThanOrEqualTo(10 * transfer));
    await client.rekey();
    await client.ping();
    await client.rekey();
    expect(server.exchanges, before + 2);
  }
  expect(server.newKeysReceived, server.exchanges);
  await client.close();
}

/// The server's end of one connection: enough of SSH to exchange keys in any
/// order, let any user in, answer global requests and stream a command's output.
class _Server {
  _Server(this.cipher, {this.strict = true, this.kex = SSHKexType.x25519});

  final SSHCipherType cipher;
  final bool strict;
  final SSHKexType kex;

  /// How it goes on once the client has sent its part of an exchange.
  void Function(_Server server) answer = (server) => server
    ..reply()
    ..newKeys();

  /// How it goes on once the client has asked for a group.
  void Function(_Server server) answerGroup = (server) => server.group();

  /// Starts an exchange each time it has streamed this many bytes.
  int? rekeyEvery;

  /// The length of the output of a command.
  var toStream = 0;

  /// What the client has sent on the channel.
  final received = BytesBuilder();

  var exchanges = 0;
  var newKeysReceived = 0;

  static const _version = 'SSH-2.0-test';

  final _input = StreamController<Uint8List>();
  late final _socket = _Socket(_input.stream, _receive);

  var _greeted = false;
  var _exchanging = false;
  Uint8List? _kexInit;
  late Uint8List _clientKexInit;
  late SSHKexDH _group;
  late Uint8List _clientPublicKey;
  late Uint8List _reply;
  late Uint8List _secret;
  late Uint8List _hash;
  Uint8List? _sessionId;
  _Keys? _sendKeys;
  _Keys? _receiveKeys;
  var _sent = 0;
  var _receivedPackets = 0;

  int? _channel;
  var _window = 0;
  var _streamed = 0;

  static Uint8List pattern(int length) => Uint8List.fromList(
      List.generate(length, (i) => (i * 31 + i ~/ 251) & 255));
  late final _output = pattern(toStream);

  SSHClient connect({SSHHostkeyVerifyHandler? onVerifyHostKey}) => SSHClient(
        _socket,
        username: 'user',
        algorithms: SSHAlgorithms(kex: [kex], cipher: [cipher]),
        onVerifyHostKey: onVerifyHostKey,
        disableHostkeyVerification: true,
        keepAliveInterval: null,
      );

  void kexInit() {
    _exchanging = true;
    send(
      _kexInit = SSH_Message_KexInit(
        kexAlgorithms: [
          kex.name,
          if (strict) SSHKexPseudoAlgorithm.strictKexServer,
        ],
        serverHostKeyAlgorithms: [SSHHostkeyType.ed25519.name],
        encryptionClientToServer: [cipher.name],
        encryptionServerToClient: [cipher.name],
        macClientToServer: const [],
        macServerToClient: const [],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode(),
    );
  }

  void group() =>
      send(SSH_Message_KexDH_GexGroup(p: _group.p, g: _group.g).encode());

  void reply() {
    final hostKey = Uint8List.fromList(List.filled(51, 7));
    final signature = Uint8List(4);
    final group = kex.isGroupExchange ? _group : null;
    final Uint8List publicKey;
    if (group == null) {
      final x25519 = SSHKexX25519();
      publicKey = x25519.publicKey;
      _secret = SSHKexUtils.encodeMpintSecret(
        x25519.computeSecret(_clientPublicKey),
      );
      _reply = SSH_Message_KexECDH_Reply(
        hostPublicKey: hostKey,
        ecdhPublicKey: publicKey,
        signature: signature,
      ).encode();
    } else {
      publicKey = encodeBigInt(group.e);
      _secret = SSHKexUtils.encodeMpintSecret(
        group.computeSecret(decodeBigIntWithSign(1, _clientPublicKey)),
      );
      _reply = SSH_Message_KexDH_GexReply(
        hostPublicKey: hostKey,
        f: group.e,
        signature: signature,
      ).encode();
    }
    _hash = SSHKexUtils.computeExchangeHash(
      digest: SHA256Digest(),
      groupExchange: group,
      clientVersion: 'SSH-2.0-DartSSH_2.0',
      serverVersion: _version,
      clientKexInit: _clientKexInit,
      serverKexInit: _kexInit!,
      hostKey: hostKey,
      clientPublicKey: _clientPublicKey,
      serverPublicKey: publicKey,
      encodedSecret: _secret,
    );
    _sessionId ??= _hash;
    send(_reply);
  }

  void repeatReply() => send(_reply);

  void newKeys() {
    send(SSH_Message_NewKeys().encode());
    _sendKeys = _keys(SSHDeriveKeyType.serverKey, SSHDeriveKeyType.serverIV);
    if (strict) _sent = 0;
    _exchanging = false;
    exchanges++;
    _stream();
  }

  void send(Uint8List payload) {
    if (_input.isClosed) return;
    final keys = _sendKeys;
    _input.add(keys == null
        ? SSHPacket.pack(payload, align: 8)
        : keys.seal(payload, _sent));
    _sent++;
  }

  _Keys _keys(SSHDeriveKeyType key, SSHDeriveKeyType iv) {
    Uint8List derive(SSHDeriveKeyType type, int size) => SSHKexUtils.deriveKey(
          digest: SHA256Digest(),
          encodedSecret: _secret,
          exchangeHash: _hash,
          keyType: type,
          sessionId: _sessionId!,
          keySize: size,
        );
    return cipher == SSHCipherType.chacha20poly1305
        ? _ChaChaKeys(derive(key, 64))
        : _GcmKeys(derive(key, cipher.keySize), derive(iv, 12));
  }

  /// The client writes one packet at a time, so there is nothing to split.
  void _receive(Uint8List data) {
    if (!_greeted) {
      _greeted = true;
      _input.add(Uint8List.fromList('$_version\r\n'.codeUnits));
      kexInit();
      return;
    }
    final packet = _receiveKeys?.open(data, _receivedPackets) ?? data;
    _receivedPackets++;
    final payload = Uint8List.sublistView(
        packet, 5, packet.length - SSHPacket.readPaddingLength(packet));
    switch (payload[0]) {
      case SSH_Message_KexInit.messageId:
        _clientKexInit = payload;
        if (!_exchanging) kexInit();
      case SSH_Message_KexECDH_Init.messageId:
        _clientPublicKey =
            SSH_Message_KexECDH_Init.decode(payload).ecdhPublicKey;
        answer(this);
      case SSH_Message_KexDH_GexRequest.messageId:
        _group = SSHKexDH.group14();
        answerGroup(this);
      case SSH_Message_KexDH_GexInit.messageId:
        _clientPublicKey =
            encodeBigInt(SSH_Message_KexDH_GexInit.decode(payload).e);
        answer(this);
      case SSH_Message_NewKeys.messageId:
        newKeysReceived++;
        _receiveKeys =
            _keys(SSHDeriveKeyType.clientKey, SSHDeriveKeyType.clientIV);
        if (strict) _receivedPackets = 0;
      case SSH_Message_Service_Request.messageId:
        send(SSH_Message_Service_Accept('ssh-userauth').encode());
      case SSH_Message_Userauth_Request.messageId:
        send(SSH_Message_Userauth_Success().encode());
      case SSH_Message_Global_Request.messageId:
        send(SSH_Message_Request_Failure().encode());
      case SSH_Message_Channel_Open.messageId:
        final open = SSH_Message_Channel_Open.decode(payload);
        _channel = open.senderChannel;
        _window = open.initialWindowSize;
        send(SSH_Message_Channel_Confirmation(
          recipientChannel: open.senderChannel,
          senderChannel: 0,
          initialWindowSize: 1 << 30,
          maximumPacketSize: 32768,
          data: Uint8List(0),
        ).encode());
      case SSH_Message_Channel_Request.messageId:
        send(SSH_Message_Channel_Success(recipientChannel: _channel!).encode());
        _streamed = 0;
        _stream();
      case SSH_Message_Channel_Data.messageId:
        received.add(SSH_Message_Channel_Data.decode(payload).data);
      case SSH_Message_Channel_Window_Adjust.messageId:
        _window += SSH_Message_Channel_Window_Adjust.decode(payload).bytesToAdd;
        _stream();
    }
  }

  /// Sends output until an exchange begins, then again from [newKeys].
  void _stream() {
    final channel = _channel;
    if (channel == null) return;
    while (!_exchanging && _streamed < toStream) {
      final before = _streamed;
      final end = [before + 20000, before + _window, toStream]
          .reduce((a, b) => a < b ? a : b);
      if (end == before) return;
      _window -= end - before;
      _streamed = end;
      send(SSH_Message_Channel_Data(
        recipientChannel: channel,
        data: Uint8List.sublistView(_output, before, end),
      ).encode());
      if (_streamed == toStream) {
        send(SSH_Message_Channel_EOF(recipientChannel: channel).encode());
      } else if (rekeyEvery case final every?
          when _streamed ~/ every > before ~/ every) {
        kexInit();
      }
    }
  }
}

/// The keys of one direction, which seal and open packets by their number.
abstract class _Keys {
  Uint8List seal(Uint8List payload, int number);

  /// The packet in the clear, laid out as without a cipher.
  Uint8List open(Uint8List data, int number);

  /// The packet without its length field is a multiple of [align].
  static Uint8List pad(Uint8List payload, int align) {
    var padding = align - (payload.length + 1) % align;
    if (padding < 4) padding += align;
    final packet = Uint8List(5 + payload.length + padding)..[4] = padding;
    ByteData.sublistView(packet).setUint32(0, packet.length - 4);
    return packet..setAll(5, payload);
  }
}

class _ChaChaKeys implements _Keys {
  _ChaChaKeys(Uint8List key) : _cipher = OpenSSHChaCha20Poly1305(key);

  final OpenSSHChaCha20Poly1305 _cipher;

  @override
  Uint8List seal(Uint8List payload, int number) =>
      _cipher.encryptPacket(_Keys.pad(payload, 8), number);

  @override
  Uint8List open(Uint8List data, int number) =>
      _cipher.decryptPacket(data, number);
}

class _GcmKeys implements _Keys {
  _GcmKeys(this._key, this._iv);

  final Uint8List _key;
  final Uint8List _iv;

  /// Counts by itself: the number of a packet goes on across a rekey without
  /// strict key exchange, that of AES-GCM never does (RFC 5647 section 7.1).
  var _count = 0;

  @override
  Uint8List seal(Uint8List payload, int number) {
    final packet = _Keys.pad(payload, 16);
    return _process(true, packet);
  }

  @override
  Uint8List open(Uint8List data, int number) => _process(false, data);

  Uint8List _process(bool forEncryption, Uint8List packet) {
    final nonce = Uint8List.fromList(_iv);
    var carry = _count++;
    for (var i = 11; i >= 4; i--) {
      carry += nonce[i];
      nonce[i] = carry & 0xff;
      carry >>= 8;
    }
    final length = Uint8List.sublistView(packet, 0, 4);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(forEncryption,
          AEADParameters(KeyParameter(_key), 128, nonce, length));
    final rest = cipher.process(Uint8List.sublistView(packet, 4));
    return Uint8List.fromList([...length, ...rest]);
  }
}

class _Socket implements SSHSocket, StreamSink<List<int>> {
  _Socket(this.stream, this._onWrite);

  @override
  final Stream<Uint8List> stream;

  final void Function(Uint8List data) _onWrite;
  final _done = Completer<void>();

  @override
  StreamSink<List<int>> get sink => this;

  @override
  void add(List<int> data) {
    if (!_done.isCompleted) _onWrite(Uint8List.fromList(data));
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) => stream.forEach(add);

  @override
  Future<void> flush() async {}

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async => destroy();

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
  }
}
