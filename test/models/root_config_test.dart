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
          mode: RootProxyMode.tproxy,
          bootAutoStart: true,
          shareHotspot: true,
          ipv6: true,
        )
        .toJson();
    final decoded = RootConfig.fromJson(encoded);
    expect(decoded.mode, RootProxyMode.tproxy);
    expect(decoded.bootAutoStart, isTrue);
    expect(decoded.shareHotspot, isTrue);
    expect(decoded.ipv6, isTrue);
    expect(decoded.bypassPrivate, isTrue);
  });

  test('RootProxyMode parses known values and falls back to auto', () {
    expect(RootProxyMode.fromString('tproxy'), RootProxyMode.tproxy);
    expect(RootProxyMode.fromString('TUN'), RootProxyMode.tun);
    expect(RootProxyMode.fromString('vpn'), RootProxyMode.vpn);
    expect(RootProxyMode.fromString('unknown'), RootProxyMode.auto);
    expect(RootProxyMode.vpn.isRoot, isFalse);
    expect(RootProxyMode.tproxy.isRoot, isTrue);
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

  test('rootPatchEntries injects anti-loop mark and transparent ports', () {
    final entries = rootPatchEntries(RootProxyMode.tproxy);
    final paths = entries.map((e) => e.path.join('.')).toList();
    expect(paths, contains('routing-mark'));
    expect(paths, contains('tproxy-port'));
    expect(paths, contains('dns.listen'));
    expect(paths, contains('allow-lan'));

    final tunPaths = rootPatchEntries(
      RootProxyMode.tun,
    ).map((e) => e.path.join('.'));
    expect(tunPaths, isNot(contains('tproxy-port')));
  });
}
