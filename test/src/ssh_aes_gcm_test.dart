import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/message/msg_disconnect.dart';
import 'package:dartssh2/src/message/msg_kex.dart';
import 'package:dartssh2/src/message/msg_kex_ecdh.dart';
import 'package:dartssh2/src/message/msg_request.dart';
import 'package:dartssh2/src/message/msg_service.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

import '../app_aes_gcm.dart';

const _ciphers = [SSHCipherType.aes128gcm, SSHCipherType.aes256gcm];

void main() {
  group('packets', () {
    for (final cipher in _ciphers) {
      // Whoever opens a packet checks its tag, so these also show that both
      // produce the same bytes.
      for (final appSends in [true, false]) {
        test(
            '${cipher.name} from ${appSends ? "the app's" : "the library's"} '
            'to the other', () async {
          final socket = _Socket();
          final sender = _transport(
            socket,
            cipher,
            aesGcm: appSends ? AppAesGcm.new : null,
          );
          transportTestHooks(sender).applyLocalKeys();

          final received = <Uint8List>[];
          final receiverSocket = _Socket();
          final receiver = _transport(
            receiverSocket,
            cipher,
            isServer: true,
            aesGcm: appSends ? null : AppAesGcm.new,
            onMessage: (payload) {
              received.add(payload);
              return true;
            },
          );
          transportTestHooks(receiver).applyRemoteKeys();

          final random = Random(293);
          final payloads = [
            for (var i = 0; i < 100; i++) _payload(random, 1 + i),
            for (var i = 0; i < 3; i++)
              _payload(random, 30000 + random.nextInt(2768)),
            _payload(random, 1),
          ];
          for (final payload in payloads) {
            sender.sendPacket(payload);
            receiverSocket.input.add(socket.written.last);
          }
          await pumpEventQueue(times: 1000);

          // Compared at the end: AppAesGcm has used its buffer again since.
          expect(received, payloads);

          await sender.close();
          await receiver.close();
        });
      }
    }

    // Sealed by OpenSSL, with the key and the IV that RFC 4253 section 7.2
    // derives from the secrets in [_transport].
    for (final (cipher, packets) in [
      (
        SSHCipherType.aes128gcm,
        [
          '00000010d228d16a80eb5a9b7bec064a334c664cdc60ab83ae28a3e0956671b2'
              '274a61c4',
          '000000307ffebf11ef9a65fab6276a5282c7df440219af3cfca045641e684151'
              '5fcfcaf3498fbfef725d9967c91d8eb71604f6cbc8af0247bcc6ace9c1ea2092'
              '50a50647',
        ],
      ),
      (
        SSHCipherType.aes256gcm,
        [
          '0000001082e5969c69815be1362ea3f6a127c3daabdd2e2631636e9d389cf23d'
              '4a3cc0e5',
          '00000030e1183dadd271c895bc3fe4bec21c07586f1532a3d5e8c7c941c2612d'
              'fb7b6a6deb1fa125ddd07b5a4ce46b9e1280e099001ff043c4826cda02a77c5c'
              '4e70ee27',
        ],
      ),
    ]) {
      test('${cipher.name} opens what OpenSSL sealed', () {
        final transport = _transport(
          _Socket(),
          cipher,
          isServer: true,
          aesGcm: AppAesGcm.new,
        );
        final hooks = transportTestHooks(transport)..applyRemoteKeys();
        for (final packet in packets) {
          hooks.buffer.add(Uint8List.fromList(hex.decode(packet)));
        }
        expect(hooks.consumePacket(), [0x5e, ...'first'.codeUnits]);
        expect(hooks.consumePacket(), [0x5e, for (var i = 0; i < 40; i++) i]);
        transport.close();
      });
    }

    test('a key exchange that selects another cipher disposes of both', () {
      final objects = <AppAesGcm>[];
      final transport = _transport(
        _Socket(),
        SSHCipherType.aes256gcm,
        aesGcm: (key) => (objects..add(AppAesGcm(key))).last,
      );
      final hooks = transportTestHooks(transport)
        ..applyLocalKeys()
        ..applyRemoteKeys();
      expect(objects.map((object) => object.disposed), [0, 0]);

      hooks
        ..clientCipherType = SSHCipherType.aes128ctr
        ..serverCipherType = SSHCipherType.aes128ctr
        ..clientMacType = SSHMacType.hmacSha256
        ..serverMacType = SSHMacType.hmacSha256
        ..applyLocalKeys();
      expect(objects.map((object) => object.disposed), [1, 0]);
      hooks.applyRemoteKeys();
      expect(objects.map((object) => object.disposed), [1, 1]);

      transport.close();
      expect(objects.map((object) => object.disposed), [1, 1]);
    });
  });

  group('a connection', () {
    for (final cipher in _ciphers) {
      test('uses one object for each direction and key with ${cipher.name}',
          () async {
        final app = _App();
        final server = _Server(cipher);
        final client = server.connect(app.create);
        await client.authenticated;
        await client.ping();

        expect(app.objects, hasLength(2));
        final [sends, receives] = app.objects;
        expect(sends.key, hasLength(cipher.keySize));
        expect(receives.key, hasLength(cipher.keySize));
        expect(sends.key, isNot(receives.key));
        expect((sends.encrypted, sends.decrypted), (server.received, 0));
        expect((receives.encrypted, receives.decrypted), (0, server.sent));

        await client.rekey();
        await client.ping();
        expect(app.objects, hasLength(4));
        expect(app.disposals, [1, 1, 0, 0]);

        server.rekey();
        await client.ping();
        await client.ping();
        expect(app.objects, hasLength(6));
        expect(app.disposals, [1, 1, 1, 1, 0, 0]);
        expect({for (final object in app.objects) hex.encode(object.key)},
            hasLength(6));

        await client.close();
        expect(app.disposals, everyElement(1));
      });
    }

    final endings = <String, FutureOr<void> Function(SSHClient, _Server)>{
      'close': (client, _) => client.close(),
      'close twice': (client, _) =>
          Future.wait([client.close(), client.close()]),
      'disconnect': (client, _) => client.disconnect(),
      'the server closing the socket': (_, server) => server.input.close(),
      'a socket error': (_, server) => server.input.addError('reset'),
      'a disconnect message from the server': (_, server) => server.send(
            SSH_Message_Disconnect.fromReason(SSHDisconnectReason.byApplication)
                .encode(),
          ),
      'a packet with a wrong tag': (_, server) {
        server.corruptNext = true;
        server.send(Uint8List.fromList([2, 0, 0, 0, 0]));
      },
      'close between the two NEWKEYS of a rekey': (client, server) async {
        server.holdNewKeys = true;
        client.rekey().ignore();
        await pumpEventQueue();
        await client.close();
      },
      'a rekey with another host key': (client, server) {
        server.hostKey = Uint8List.fromList(List.filled(51, 8));
        client.rekey().ignore();
      },
    };
    for (final MapEntry(key: name, value: end) in endings.entries) {
      test('disposes of each object once after $name', () async {
        final app = _App();
        final server = _Server(SSHCipherType.aes256gcm);
        final client = server.connect(app.create);
        await client.authenticated;
        await client.rekey();

        await end(client, server);
        await client.done.then((_) {}, onError: (_) {});
        await pumpEventQueue();

        expect(app.objects.length, greaterThanOrEqualTo(4));
        expect(app.disposals, everyElement(1));
      });
    }

    test('that ends before the first NEWKEYS arrives disposes of its object',
        () async {
      final app = _App();
      final server = _Server(SSHCipherType.aes256gcm)..holdNewKeys = true;
      final client = server.connect(app.create);
      await pumpEventQueue();
      expect(app.disposals, [0]);
      await client.close();
      expect(app.disposals, [1]);
    });

    test('closes although dispose throws, and logging that too', () async {
      final app = _App()..onDispose = () => throw StateError('no');
      final server = _Server(SSHCipherType.aes256gcm);
      final logged = <String>[];
      final uncaught = <Object>[];
      await runZonedGuarded(
        () async {
          final client = server.connect(
            app.create,
            printDebug: (message) {
              if (!message!.contains('dispose failed')) return;
              logged.add(message);
              throw StateError('no log');
            },
          );
          await client.authenticated;
          await client.rekey();
          await client.ping();
          await client.close();
        },
        (error, stackTrace) => uncaught.add(error),
      );
      await pumpEventQueue();
      expect(app.disposals, [1, 1, 1, 1]);
      expect(server.socket.isClosed, isTrue);
      expect(
        logged,
        List.filled(4, 'SSHAesGcm.dispose failed: Bad state: no'),
      );
      expect(uncaught, isEmpty);
    });
  });

  group('an error', () {
    late _App app;
    late _Server server;
    late SSHClient client;

    setUp(() async {
      app = _App();
      server = _Server(SSHCipherType.aes256gcm);
      client = server.connect(app.create);
      await client.authenticated;
    });

    tearDown(() {
      expect(client.isClosed, isTrue);
      expect(app.disposals, everyElement(1));
    });

    test('for a wrong tag is an SSHPacketError, as without the app', () async {
      final done = expectLater(
        client.done,
        throwsA(isA<SSHPacketError>().having((error) => error.message,
            'message', 'AEAD authentication failed: Exception: wrong tag')),
      );
      server.corruptNext = true;
      server.send(Uint8List.fromList([2, 0, 0, 0, 0]));
      await done;
    });

    for (final (name, result) in <(String, Uint8List Function(Uint8List))>[
      ('throws', (_) => throw UnsupportedError('no AES here')),
      ('returns nothing', (_) => Uint8List(0)),
      ('returns its input', (input) => input),
      ('returns too much', (input) => Uint8List(input.length + 17)),
    ]) {
      final reason = name == 'throws' ? 'no AES here' : 'returned';

      test('from encrypt, which $name, sends nothing', () async {
        final done = expectLater(
          client.done,
          throwsA(isA<SSHInternalError>()
              .having((error) => '$error', 'text', contains(reason))),
        );
        app.replaceEncrypt = result;
        final written = server.socket.written.length;
        await expectLater(client.ping(), throwsA(isA<SSHInternalError>()));
        await done;
        expect(server.socket.written, hasLength(written));
        await expectLater(client.ping(), throwsA(isA<SSHError>()));
      });

      test('from decrypt, which $name, delivers nothing', () async {
        final done = expectLater(
          client.done,
          throwsA(isA<SSHError>()
              .having((error) => '$error', 'text', contains(reason))),
        );
        app.replaceDecrypt = result;
        await expectLater(client.ping(), throwsA(isA<SSHError>()));
        await done;
      });
    }
  });

  group('creating the object', () {
    test('is left out when NEWKEYS could not be sent', () async {
      final app = _App();
      final client = _Server(SSHCipherType.aes256gcm).connect(app.create);
      await client.authenticated;
      app.replaceEncrypt = (input) => input[1] == SSH_Message_NewKeys.messageId
          ? throw UnsupportedError('no AES here')
          : null;
      client.rekey().ignore();
      await expectLater(client.done, throwsA(isA<SSHInternalError>()));
      await pumpEventQueue();
      expect(app.disposals, [1, 1]);
    });

    for (final failing in [1, 2]) {
      test('fails for number $failing: the connection ends', () async {
        final app = _App();
        late final SSHClient client;
        final server = _Server(SSHCipherType.aes256gcm);
        client = server.connect((key) {
          if (app.objects.length + 1 < failing) return app.create(key);
          // Runs before the error has made its way to whoever waits for it.
          scheduleMicrotask(client.disconnect);
          throw UnsupportedError('no AES here');
        });
        await expectLater(
          client.done,
          throwsA(isA<SSHInternalError>()
              .having((error) => error.error, 'error', isUnsupportedError)),
        );
        await pumpEventQueue();
        expect(app.disposals, List.filled(failing - 1, 1));
        // The version, KEXINIT, the key exchange and NEWKEYS, and nothing after
        // them: the first object is created when cleartext is no longer valid.
        expect(server.socket.written, hasLength(4));
      });
    }

    test('closes the client: the object is disposed of', () async {
      final app = _App();
      late final SSHClient client;
      client = _Server(SSHCipherType.aes256gcm).connect((key) {
        client.close();
        return app.create(key);
      });
      await client.done;
      await pumpEventQueue();
      expect(app.disposals, [1]);
    });
  });
}

Uint8List _payload(Random random, int length) => Uint8List.fromList(
      // 94 is a channel message, which the transport passes on.
      [94, for (var i = 1; i < length; i++) random.nextInt(256)],
    );

/// A transport with [cipher] negotiated and fixed secrets, whose keys the test
/// has yet to apply.
SSHTransport _transport(
  _Socket socket,
  SSHCipherType cipher, {
  bool isServer = false,
  SSHAesGcmFactory? aesGcm,
  SSHMessageHandler? onMessage,
}) {
  final transport = SSHTransport(
    socket,
    isServer: isServer,
    aesGcm: aesGcm,
    onMessage: onMessage,
  );
  transportTestHooks(transport)
    ..remoteVersion = 'SSH-2.0-test'
    ..kexType = SSHKexType.x25519
    ..sharedSecret = BigInt.one
    ..exchangeHash = Uint8List.fromList(List.filled(32, 3))
    ..sessionId = Uint8List.fromList(List.filled(32, 4))
    ..clientCipherType = cipher
    ..serverCipherType = cipher
    ..kexInProgress = false;
  return transport;
}

/// The app's side: it keeps the objects it creates, and can make them fail.
class _App {
  final objects = <AppAesGcm>[];

  /// Used instead of the objects, unless they return null.
  Uint8List? Function(Uint8List input)? replaceEncrypt;
  Uint8List? Function(Uint8List input)? replaceDecrypt;

  void Function()? onDispose;

  SSHAesGcm create(Uint8List key) {
    final object = AppAesGcm(key);
    objects.add(object);
    return _Replaceable(this, object);
  }

  Iterable<int> get disposals => objects.map((object) => object.disposed);
}

class _Replaceable implements SSHAesGcm {
  _Replaceable(this._app, this._object);

  final _App _app;
  final AppAesGcm _object;

  @override
  Uint8List encrypt(Uint8List nonce, Uint8List aad, Uint8List plaintext) =>
      _app.replaceEncrypt?.call(plaintext) ??
      _object.encrypt(nonce, aad, plaintext);

  @override
  Uint8List decrypt(Uint8List nonce, Uint8List aad, Uint8List input) =>
      _app.replaceDecrypt?.call(input) ?? _object.decrypt(nonce, aad, input);

  @override
  void dispose() {
    _object.dispose();
    _app.onDispose?.call();
  }
}

/// A server for one connection, with an AES-GCM of its own: enough of SSH to
/// exchange keys, let any user in and answer global requests.
class _Server {
  _Server(this.cipher);

  final SSHCipherType cipher;

  /// Whether to leave out the NEWKEYS that ends a key exchange.
  var holdNewKeys = false;

  /// Whether to flip a bit in the next packet's tag.
  var corruptNext = false;

  var hostKey = Uint8List.fromList(List.filled(51, 7));

  /// How many encrypted packets have come in and gone out with the keys in use.
  var received = 0;
  var sent = 0;

  static const _version = 'SSH-2.0-test';
  static final _clientVersion = 'SSH-2.0-DartSSH_2.0';

  late final socket = _Socket(onWrite: _receive);
  StreamController<Uint8List> get input => socket.input;

  var _greeted = false;
  Uint8List? _kexInit;
  late Uint8List _clientKexInit;
  Uint8List? _sessionId;
  ({Uint8List key, Uint8List iv})? _sendKeys;
  ({Uint8List key, Uint8List iv})? _receiveKeys;
  late ({Uint8List key, Uint8List iv}) _nextReceiveKeys;

  SSHClient connect(SSHAesGcmFactory aesGcm, {SSHPrintHandler? printDebug}) =>
      SSHClient(
        socket,
        username: 'user',
        printDebug: printDebug,
        algorithms: SSHAlgorithms(
          kex: const [SSHKexType.x25519],
          cipher: [cipher],
        ),
        aesGcm: aesGcm,
        disableHostkeyVerification: true,
        keepAliveInterval: null,
      );

  void rekey() => send(
        _kexInit = SSH_Message_KexInit(
          kexAlgorithms: [SSHKexType.x25519.name],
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

  void send(Uint8List payload) {
    final keys = _sendKeys;
    if (keys == null) {
      input.add(SSHPacket.pack(payload, align: 8));
      return;
    }
    // Aligned without the length field, which AES-GCM leaves in the clear.
    var padding = 16 - (payload.length + 1) % 16;
    if (padding < 4) padding += 16;
    final plaintext =
        Uint8List.fromList([padding, ...payload, ...Uint8List(padding)]);
    final aad = Uint8List(4)
      ..buffer.asByteData().setUint32(0, plaintext.length);
    final sealed = _aesGcm(true, keys, sent++, aad, plaintext);
    if (corruptNext) sealed[sealed.length - 1] ^= 1;
    corruptNext = false;
    input.add(Uint8List.fromList([...aad, ...sealed]));
  }

  /// The client writes one packet at a time, so there is nothing to split.
  void _receive(Uint8List data) {
    if (!_greeted) {
      _greeted = true;
      input.add(Uint8List.fromList('$_version\r\n'.codeUnits));
      rekey();
      return;
    }
    final keys = _receiveKeys;
    final Uint8List packet;
    if (keys == null) {
      packet = data;
    } else {
      final aad = Uint8List.sublistView(data, 0, 4);
      packet = Uint8List.fromList([
        ...aad,
        ..._aesGcm(
            false, keys, received++, aad, Uint8List.sublistView(data, 4)),
      ]);
    }
    _handle(Uint8List.sublistView(
        packet, 5, packet.length - SSHPacket.readPaddingLength(packet)));
  }

  void _handle(Uint8List payload) {
    switch (payload[0]) {
      case SSH_Message_KexInit.messageId:
        _clientKexInit = payload;
        if (_kexInit == null) rekey();
      case SSH_Message_KexECDH_Init.messageId:
        _exchangeKeys(SSH_Message_KexECDH_Init.decode(payload).ecdhPublicKey);
      case SSH_Message_NewKeys.messageId:
        _receiveKeys = _nextReceiveKeys;
        received = 0;
      case SSH_Message_Service_Request.messageId:
        send(SSH_Message_Service_Accept('ssh-userauth').encode());
      case SSH_Message_Userauth_Request.messageId:
        send(SSH_Message_Userauth_Success().encode());
      case SSH_Message_Global_Request.messageId:
        send(SSH_Message_Request_Failure().encode());
    }
  }

  void _exchangeKeys(Uint8List clientPublicKey) {
    final kex = SSHKexX25519();
    final secret = SSHKexUtils.encodeMpintSecret(
      kex.computeSecret(clientPublicKey),
    );
    final hash = SSHKexUtils.computeExchangeHash(
      digest: SHA256Digest(),
      clientVersion: _clientVersion,
      serverVersion: _version,
      clientKexInit: _clientKexInit,
      serverKexInit: _kexInit!,
      hostKey: hostKey,
      clientPublicKey: clientPublicKey,
      serverPublicKey: kex.publicKey,
      encodedSecret: secret,
    );
    final sessionId = _sessionId ??= hash;
    Uint8List derive(SSHDeriveKeyType type, int size) => SSHKexUtils.deriveKey(
          digest: SHA256Digest(),
          encodedSecret: secret,
          exchangeHash: hash,
          keyType: type,
          sessionId: sessionId,
          keySize: size,
        );

    _nextReceiveKeys = (
      key: derive(SSHDeriveKeyType.clientKey, cipher.keySize),
      iv: derive(SSHDeriveKeyType.clientIV, 12),
    );
    send(SSH_Message_KexECDH_Reply(
      hostPublicKey: hostKey,
      ecdhPublicKey: kex.publicKey,
      signature: Uint8List(4),
    ).encode());
    _kexInit = null;
    if (holdNewKeys) return;
    send(SSH_Message_NewKeys().encode());
    _sendKeys = (
      key: derive(SSHDeriveKeyType.serverKey, cipher.keySize),
      iv: derive(SSHDeriveKeyType.serverIV, 12),
    );
    sent = 0;
  }

  static Uint8List _aesGcm(
    bool forEncryption,
    ({Uint8List key, Uint8List iv}) keys,
    int packet,
    Uint8List aad,
    Uint8List input,
  ) {
    // RFC 5647 section 7.1: a counter of 64 bits after a fixed part.
    final nonce = Uint8List.fromList(keys.iv);
    var carry = packet;
    for (var i = 11; i >= 4; i--) {
      carry += nonce[i];
      nonce[i] = carry & 0xff;
      carry >>= 8;
    }
    final cipher = GCMBlockCipher(AESEngine())
      ..init(
        forEncryption,
        AEADParameters(KeyParameter(keys.key), 128, nonce, aad),
      );
    return cipher.process(input);
  }
}

/// A socket in memory that keeps what is written to it.
class _Socket implements SSHSocket, StreamSink<List<int>> {
  _Socket({this.onWrite});

  final void Function(Uint8List data)? onWrite;

  final input = StreamController<Uint8List>();
  final written = <Uint8List>[];
  final _done = Completer<void>();

  bool get isClosed => _done.isCompleted;

  @override
  Stream<Uint8List> get stream => input.stream;

  @override
  StreamSink<List<int>> get sink => this;

  @override
  void add(List<int> data) {
    final bytes = Uint8List.fromList(data);
    written.add(bytes);
    onWrite?.call(bytes);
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
    unawaited(input.close());
  }
}
