import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_service.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:test/test.dart';

/// preferredAuthMethods, maxPasswordAttempts and
/// maxKeyboardInteractiveAttempts, driven by the server's replies.
void main() {
  Future<void> tick() => Future<void>.delayed(Duration.zero);

  late _FakeSSHSocket socket;
  late SSHClient client;

  /// The method of each SSH_MSG_USERAUTH_REQUEST the client sent, in order.
  late List<String> sent;

  void create({
    List<SSHAuthMethod>? preferred,
    int passwordAttempts = 1,
    int interactiveAttempts = 1,
    SSHPasswordRequestHandler? password,
    SSHUserInfoRequestHandler? interactive,
    SSHChangePasswordRequestHandler? changePassword,
    List<SSHIdentity>? identities,
  }) {
    sent = [];
    socket = _FakeSSHSocket();
    client = SSHClient(
      socket,
      username: 'user',
      preferredAuthMethods: preferred,
      maxPasswordAttempts: passwordAttempts,
      maxKeyboardInteractiveAttempts: interactiveAttempts,
      onPasswordRequest: password,
      onUserInfoRequest: interactive,
      onChangePasswordRequest: changePassword,
      identities: identities,
      keepAliveInterval: null,
      printTrace: (message) {
        final match = RegExp(r'^-> .*Userauth_Request\(.*methodName: ([\w-]+)')
            .firstMatch(message ?? '');
        if (match != null) sent.add(match[1]!);
      },
    );
    client.sessionId = Uint8List(32);
  }

  Future<void> start() async {
    client.handlePacket(SSH_Message_Service_Accept('ssh-userauth').encode());
    await tick();
  }

  Future<void> failure(List<String> methodsLeft, {bool partial = false}) async {
    client.handlePacket(SSH_Message_Userauth_Failure(
      methodsLeft: methodsLeft,
      partialSuccess: partial,
    ).encode());
    await tick();
  }

  Future<void> infoRequest([int prompts = 1]) async {
    client.handlePacket(SSH_Message_Userauth_InfoRequest(
      name: '',
      instruction: '',
      lang: '',
      prompts: [
        for (var i = 0; i < prompts; i++) SSHUserInfoPrompt('Password: ', false)
      ],
    ).encode());
    await tick();
  }

  Future<void> expectAuthFails() async {
    await expectLater(
      client.authenticated,
      throwsA(isA<SSHAuthFailError>()),
    );
  }

  SSHIdentity identity() => SSHIdentity.custom(
        type: 'ssh-ed25519',
        publicKey: SSHRawHostKey(Uint8List.fromList([1])),
        signer: (_) => SSHRawSignature(Uint8List.fromList([2])),
      );

  group('defaults', () {
    test('keep the order and send one password and one conversation', () async {
      var passwords = 0;
      create(
        identities: [identity()],
        password: () {
          passwords++;
          return 'secret';
        },
        interactive: (request) => [for (final _ in request.prompts) 'secret'],
      );
      final failed = expectAuthFails();
      await start();
      const all = ['publickey', 'password', 'keyboard-interactive'];
      await failure(all);
      // The server still allows password, but one attempt is the default.
      await failure(all);
      await infoRequest();
      await failure(all);
      await failed;

      expect(sent, ['publickey', 'password', 'keyboard-interactive']);
      expect(passwords, 1);
    });
  });

  group('maxPasswordAttempts', () {
    test('asks again after a rejected password, up to the limit', () async {
      var calls = 0;
      create(
        passwordAttempts: 3,
        password: () => 'attempt ${++calls}',
      );
      final failed = expectAuthFails();
      await start();
      await failure(['password']);
      await failure(['password']);
      await failure(['password']);
      await failed;

      expect(calls, 3);
      expect(sent, ['password', 'password', 'password']);
    });

    test('a password accepted on a retry authenticates', () async {
      var calls = 0;
      create(
        passwordAttempts: 2,
        password: () => ++calls == 1 ? 'wrong' : 'right',
      );
      await start();
      await failure(['password']);
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      expect(calls, 2);
      expect(client.isClosed, isFalse);
      await client.close();
    });

    test('does not retry once the server stops allowing password', () async {
      var calls = 0;
      create(
        passwordAttempts: 3,
        password: () {
          calls++;
          return 'secret';
        },
        interactive: (request) => [for (final _ in request.prompts) 'secret'],
      );
      await start();
      await failure(['keyboard-interactive']);

      expect(calls, 1);
      expect(sent, ['password', 'keyboard-interactive']);
      await client.close();
    });

    test('a null password gives up on the method despite the limit', () async {
      var calls = 0;
      create(
        passwordAttempts: 3,
        password: () {
          calls++;
          return null;
        },
      );
      final failed = expectAuthFails();
      await start();
      // Only `none` is left, which the server refuses.
      await failure(['password']);
      await failed;

      expect(calls, 1);
      expect(sent, ['none']);
    });

    test('a password change belongs to the attempt that started it', () async {
      var calls = 0;
      create(
        passwordAttempts: 2,
        password: () {
          calls++;
          return 'expired';
        },
        changePassword: (_) => SSHChangePasswordResponse('expired', 'new'),
      );
      final failed = expectAuthFails();
      await start();
      client.handlePacket(
        SSH_Message_Userauth_Passwd_ChangeReq(prompt: 'change').encode(),
      );
      await tick();
      await failure(['password']);
      await failure(['password']);
      await failed;

      // Two attempts, the first with its change request: three requests.
      expect(calls, 2);
      expect(sent, ['password', 'password', 'password']);
    });

    test('starts afresh for the next factor after a partial success', () async {
      var calls = 0;
      create(
        passwordAttempts: 2,
        password: () {
          calls++;
          return 'secret';
        },
      );
      final failed = expectAuthFails();
      await start();
      await failure(['password']);
      await failure(['password'], partial: true);
      // The second factor gets its own two attempts.
      await failure(['password']);
      await failure(['password']);
      await failed;

      expect(calls, 4);
    });
  });

  group('maxKeyboardInteractiveAttempts', () {
    test('counts a conversation once, however many rounds it has', () async {
      var rounds = 0;
      create(
        interactiveAttempts: 2,
        interactive: (request) {
          rounds++;
          return [for (final _ in request.prompts) 'secret'];
        },
      );
      final failed = expectAuthFails();
      await start();
      await infoRequest(0);
      await infoRequest();
      await infoRequest();
      await failure(['keyboard-interactive']);
      await infoRequest();
      await failure(['keyboard-interactive']);
      await failed;

      expect(sent, ['keyboard-interactive', 'keyboard-interactive']);
      expect(rounds, 4);
    });

    test('a null response gives up on the method despite the limit', () async {
      create(
        interactiveAttempts: 3,
        interactive: (_) => null,
      );
      final failed = expectAuthFails();
      await start();
      await infoRequest();
      await failure(['keyboard-interactive']);
      await failed;

      expect(sent, ['keyboard-interactive', 'none']);
    });
  });

  group('preferredAuthMethods', () {
    test('sets the order', () async {
      create(
        preferred: [SSHAuthMethod.keyboardInteractive, SSHAuthMethod.password],
        password: () => 'secret',
        interactive: (request) => [for (final _ in request.prompts) 'secret'],
      );
      final failed = expectAuthFails();
      await start();
      await infoRequest();
      await failure(['password', 'keyboard-interactive']);
      await failure(['password', 'keyboard-interactive']);
      await failed;

      expect(sent, ['keyboard-interactive', 'password']);
    });

    test('never tries a method left out, even if the server offers it',
        () async {
      var passwordCalls = 0;
      create(
        preferred: [SSHAuthMethod.keyboardInteractive],
        password: () {
          passwordCalls++;
          return 'secret';
        },
        interactive: (request) => [for (final _ in request.prompts) 'secret'],
      );
      final failed = expectAuthFails();
      await start();
      await infoRequest();
      await failure(['password', 'keyboard-interactive']);
      await failed;

      expect(sent, ['keyboard-interactive']);
      expect(passwordCalls, 0);
    });

    test('skips a listed method that has nothing to offer', () async {
      create(
        preferred: [SSHAuthMethod.publicKey, SSHAuthMethod.password],
        password: () => 'secret',
      );
      final failed = expectAuthFails();
      await start();
      await failure(['publickey', 'password']);
      await failed;

      expect(sent, ['password']);
    });

    test('with none first, asks the server before offering credentials',
        () async {
      create(
        preferred: [SSHAuthMethod.none, SSHAuthMethod.password],
        password: () => 'secret',
      );
      await start();
      await failure(['password']);

      expect(sent, ['none', 'password']);
      await client.close();
    });

    test('ignores duplicates, and is copied and unmodifiable', () async {
      final preferred = [
        SSHAuthMethod.password,
        SSHAuthMethod.password,
        SSHAuthMethod.none,
      ];
      create(preferred: preferred, password: () => 'secret');
      preferred.clear();

      expect(
        client.preferredAuthMethods,
        [SSHAuthMethod.password, SSHAuthMethod.none],
      );
      expect(
        () => client.preferredAuthMethods!.add(SSHAuthMethod.hostbased),
        throwsUnsupportedError,
      );
      final failed = expectAuthFails();
      await start();
      // Once the server has answered, the client follows the methods it
      // allows, which never include `none`, so `none` is not tried here.
      await failure(['password']);
      await failed;
      expect(sent, ['password']);
    });

    test('an empty list fails without sending a request', () async {
      create(preferred: const [], password: () => 'secret');
      final failed = expectAuthFails();
      await start();
      await failed;

      expect(sent, isEmpty);
    });
  });

  test('attempt limits must be positive, checked before anything is sent', () {
    for (final limit in [0, -1]) {
      for (final passwordLimit in [true, false]) {
        final socket = _FakeSSHSocket();
        expect(
          () => SSHClient(
            socket,
            username: 'user',
            maxPasswordAttempts: passwordLimit ? limit : 1,
            maxKeyboardInteractiveAttempts: passwordLimit ? 1 : limit,
          ),
          throwsArgumentError,
        );
        expect(socket.writes, 0);
      }
    }
  });
}

class _FakeSSHSocket implements SSHSocket {
  final _input = StreamController<Uint8List>();
  final _done = Completer<void>();
  var writes = 0;

  @override
  Stream<Uint8List> get stream => _input.stream;

  @override
  late final StreamSink<List<int>> sink = _CountingSink(() => writes++);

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

class _CountingSink implements StreamSink<List<int>> {
  _CountingSink(this._onWrite);

  final void Function() _onWrite;

  @override
  void add(List<int> data) => _onWrite();

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) => stream.drain();

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
