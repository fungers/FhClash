import 'dart:math';

import 'package:fl_clash/core/desktop/ipc_auth.dart';
import 'package:fl_clash/core/root_service.dart';
import 'package:fl_clash/models/root_config.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('RootConfig round-trips through json with expected defaults', () {
    const defaults = RootConfig();
    expect(defaults.mode, RootProxyMode.auto);
    expect(defaults.bootAutoStart, isFalse);
    expect(defaults.shareHotspot, isFalse);
    expect(defaults.ipv6, isFalse);
    expect(defaults.bypassPrivate, isTrue);

    final encoded = defaults
        .copyWith(
          mode: RootProxyMode.vpn,
          bootAutoStart: true,
          shareHotspot: true,
          ipv6: true,
        )
        .toJson();
    final decoded = RootConfig.fromJson(encoded);
    expect(decoded.mode, RootProxyMode.vpn);
    expect(decoded.bootAutoStart, isTrue);
    expect(decoded.shareHotspot, isTrue);
    expect(decoded.ipv6, isTrue);
    expect(decoded.bypassPrivate, isTrue);
  });

  test('RootProxyMode collapses legacy root modes into auto', () {
    expect(RootProxyMode.fromString('tproxy'), RootProxyMode.auto);
    expect(RootProxyMode.fromString('TUN'), RootProxyMode.auto);
    expect(RootProxyMode.fromString('auto'), RootProxyMode.auto);
    expect(RootProxyMode.fromString('vpn'), RootProxyMode.vpn);
    expect(RootProxyMode.fromString('unknown'), RootProxyMode.auto);
    expect(RootProxyMode.vpn.isRoot, isFalse);
    expect(RootProxyMode.auto.isRoot, isTrue);
  });

  test('RootIpcHandshake completes mutual auth with IpcHandshake', () {
    const token = '0123456789abcdef0123456789abcdef';
    final client = RootIpcHandshake(token, random: Random(1));
    final server = IpcHandshake(token, random: Random(2));

    final opening = client.open();
    final responderReply = server.receive(opening);
    expect(responderReply, isNotNull);

    final clientProof = client.receive(responderReply!);
    expect(client.isComplete, isTrue);

    final finalReply = server.receive(clientProof);
    expect(finalReply, isNull);
    expect(server.isComplete, isTrue);
  });

  test('RootIpcHandshake rejects wrong token', () {
    final client = RootIpcHandshake(
      '0123456789abcdef0123456789abcdef',
      random: Random(3),
    );
    final server = IpcHandshake(
      'fedcba9876543210fedcba9876543210',
      random: Random(4),
    );

    final responderReply = server.receive(client.open());
    expect(() => client.receive(responderReply!), throwsFormatException);
  });

  test('rootPatchEntries injects IPv4 listener, redir-host and sniffer', () {
    final entries = rootPatchEntries(RootProxyMode.auto);
    final paths = entries.map((e) => e.path.join('.')).toList();
    expect(paths, contains('routing-mark'));
    expect(paths, contains('tproxy-port'));
    expect(paths, contains('bind-address'));
    expect(paths, contains('dns.listen'));
    expect(paths, contains('dns.enhanced-mode'));
    expect(paths, contains('sniffer'));
    expect(paths, contains('allow-lan'));
    expect(paths, isNot(contains('listeners')));

    final v6Paths = rootPatchEntries(RootProxyMode.auto, ipv6: true)
        .map((e) => e.path.join('.'))
        .toList();
    expect(v6Paths, contains('listeners'));

    final entriesValue = entries
        .firstWhere((e) => e.path.join('.') == 'bind-address')
        .value;
    expect(entriesValue, '0.0.0.0');
  });
}
