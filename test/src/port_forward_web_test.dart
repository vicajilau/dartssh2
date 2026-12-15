@TestOn('browser')
library;

import 'package:test/test.dart';

import '../forward_utils.dart';

void main() {
  test('port forwarding is not supported on the web', () async {
    final client = authenticatedClient(FakeSSHSocket());
    addTearDown(client.close);
    await expectLater(
      client.forwardLocalPort('example.com', 80),
      throwsUnsupportedError,
    );
    await expectLater(
      client.forwardLocalPortToUnix('/run/app.sock'),
      throwsUnsupportedError,
    );
    // Without asking the server, whose answer never comes here.
    await expectLater(
      client.forwardRemotePort('localhost', 80),
      throwsUnsupportedError,
    );
  });
}
