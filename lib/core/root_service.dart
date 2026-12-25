import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:fl_clash/common/preferences.dart';
import 'package:fl_clash/common/recipe.dart';
import 'package:fl_clash/core/api/core_api.dart';
import 'package:fl_clash/core/api/core_client.dart';
import 'package:fl_clash/core/api/frame_channel.dart';
import 'package:fl_clash/core/api/rpc_core_api.dart';
import 'package:fl_clash/core/backend.dart';
import 'package:fl_clash/core/desktop/model.dart';
import 'package:fl_clash/models/root_config.dart';
import 'package:fl_clash/plugins/root.dart';

const _nonceLength = 16;
const _proofLength = 32;
const _label = 'concord-ipc/1';
const _initiatorRole = 1;
const _responderRole = 2;

final class RootIpcHandshake {
  final List<int> _key;
  final Random _random;
  Uint8List? _initiatorNonce;
  bool _complete = false;

  RootIpcHandshake(String token, {Random? random})
    : _key = utf8.encode(token),
      _random = random ?? Random.secure();

  bool get isComplete => _complete;

  Uint8List open() {
    final nonce = Uint8List.fromList(
      List<int>.generate(_nonceLength, (_) => _random.nextInt(256)),
    );
    _initiatorNonce = nonce;
    return nonce;
  }

  Uint8List receive(List<int> frame) {
    final initiator = _initiatorNonce;
    if (_complete || initiator == null) {
      throw StateError('Invalid handshake state');
    }
    if (frame.length != _nonceLength + _proofLength) {
      throw const FormatException('Malformed responder handshake frame');
    }
    final responder = Uint8List.sublistView(
      Uint8List.fromList(frame),
      0,
      _nonceLength,
    );
    final claimed = Uint8List.sublistView(
      Uint8List.fromList(frame),
      _nonceLength,
    );
    final expected = _proof(_responderRole, initiator, responder);
    if (!_constantTimeEquals(expected, claimed)) {
      throw const FormatException('Daemon rejected session token');
    }
    _complete = true;
    return Uint8List.fromList(_proof(_initiatorRole, initiator, responder));
  }

  List<int> _proof(int role, List<int> initiator, List<int> responder) {
    final data = BytesBuilder(copy: false)
      ..add(utf8.encode(_label))
      ..addByte(role)
      ..add(initiator)
      ..add(responder);
    return Hmac(sha256, _key).convert(data.takeBytes()).bytes;
  }
}

bool _constantTimeEquals(List<int> expected, List<int> actual) {
  var diff = expected.length ^ actual.length;
  for (var i = 0; i < expected.length; i++) {
    diff |= expected[i] ^ (i < actual.length ? actual[i] : 0);
  }
  return diff == 0;
}

final class RootTcpFrameChannel implements FrameChannel {
  final StreamController<Uint8List> _frames =
      StreamController<Uint8List>.broadcast();
  final StreamController<ChannelEvent> _events =
      StreamController<ChannelEvent>.broadcast();

  Socket? _socket;
  StreamSubscription<Uint8List>? _socketSub;
  BytesBuilder _buffer = BytesBuilder(copy: false);
  RootIpcHandshake? _handshake;
  Completer<int>? _connectedWaiter;
  int _generation = 0;
  bool _closed = false;

  @override
  Stream<Uint8List> get frames => _frames.stream;

  @override
  Stream<ChannelEvent> get events => _events.stream;

  @override
  int? get generation => _socket == null ? null : _generation;

  Future<int> connectEndpoint(RootRuntimeEndpoint endpoint) async {
    await disconnect();
    if (_closed) {
      throw StateError('Root TCP channel is closed');
    }
    final waiter = Completer<int>();
    _connectedWaiter = waiter;
    final handshake = RootIpcHandshake(endpoint.token);
    _handshake = handshake;
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      endpoint.port,
      timeout: const Duration(seconds: 5),
    );
    socket.setOption(SocketOption.tcpNoDelay, true);
    _socket = socket;
    _buffer = BytesBuilder(copy: false);
    _socketSub = socket.listen(
      _onData,
      onError: (Object error) => _onDisconnect(error),
      onDone: () => _onDisconnect(null),
      cancelOnError: true,
    );
    _writeFrame(handshake.open());
    return waiter.future.timeout(const Duration(seconds: 5));
  }

  void _onData(Uint8List chunk) {
    _buffer.add(chunk);
    final bytes = _buffer.takeBytes();
    var offset = 0;
    while (bytes.length - offset >= 4) {
      final length = ByteData.sublistView(
        bytes,
        offset,
        offset + 4,
      ).getUint32(0, Endian.little);
      if (bytes.length - offset - 4 < length) {
        break;
      }
      final payload = Uint8List.fromList(
        bytes.sublist(offset + 4, offset + 4 + length),
      );
      offset += 4 + length;
      final handshake = _handshake;
      if (handshake != null && !handshake.isComplete) {
        try {
          final reply = handshake.receive(payload);
          _writeFrame(reply);
          final gen = ++_generation;
          _handshake = null;
          _events.add(ChannelConnected(gen));
          final waiter = _connectedWaiter;
          if (waiter != null && !waiter.isCompleted) {
            waiter.complete(gen);
          }
        } catch (error) {
          final waiter = _connectedWaiter;
          if (waiter != null && !waiter.isCompleted) {
            waiter.completeError(error);
          }
          unawaited(disconnect(error));
          return;
        }
      } else {
        _frames.add(payload);
      }
    }
    if (offset < bytes.length) {
      _buffer.add(bytes.sublist(offset));
    }
  }

  void _onDisconnect(Object? error) {
    final activeGen = _generation;
    final sub = _socketSub;
    _socketSub = null;
    _socket = null;
    _handshake = null;
    unawaited(sub?.cancel());
    final waiter = _connectedWaiter;
    if (waiter != null && !waiter.isCompleted) {
      waiter.completeError(error ?? StateError('Daemon socket closed'));
    }
    if (!_closed && activeGen > 0) {
      _events.add(ChannelDisconnected(activeGen, error: error));
    }
  }

  void _writeFrame(List<int> payload) {
    final socket = _socket;
    if (socket == null) {
      throw StateError('Root daemon socket is not connected');
    }
    final header = ByteData(4)..setUint32(0, payload.length, Endian.little);
    socket.add(header.buffer.asUint8List());
    socket.add(payload);
  }

  @override
  Future<int> waitUntilConnected(Duration timeout) async {
    final waiter = _connectedWaiter;
    if (_socket != null && _handshake == null) {
      return _generation;
    }
    if (waiter == null) {
      throw StateError('No root daemon connection in progress');
    }
    return waiter.future.timeout(timeout);
  }

  @override
  void send(List<int> frame) {
    _writeFrame(frame);
  }

  Future<void> disconnect([Object? error]) async {
    final sub = _socketSub;
    final socket = _socket;
    _socketSub = null;
    _socket = null;
    _handshake = null;
    await sub?.cancel();
    await socket?.close();
    if (error != null && !_closed && _generation > 0) {
      _events.add(ChannelDisconnected(_generation, error: error));
    }
  }

  @override
  Future<void> close() async {
    _closed = true;
    await disconnect();
    await _frames.close();
    await _events.close();
  }
}

List<PatchEntry> rootPatchEntries(
  RootProxyMode mode, {
  bool ipv6 = false,
}) => [
  const PatchEntry.replace(['routing-mark'], rootSelfMark),
  if (mode != RootProxyMode.tun)
    const PatchEntry.replace(['tproxy-port'], rootTproxyPort),
  const PatchEntry.replace(['bind-address'], '0.0.0.0'),
  const PatchEntry.replace(['dns', 'enable'], true),
  const PatchEntry.replace(['dns', 'listen'], rootDnsListen),
  const PatchEntry.replace(['dns', 'enhanced-mode'], 'redir-host'),
  const PatchEntry.replace(['dns', 'ipv6'], ipv6),
  const PatchEntry.merge(['sniffer'], {
    'enable': true,
    'override-destination': true,
    'sniff': {
      'TLS': {
        'ports': [443, 8443],
      },
      'HTTP': {
        'ports': [80, 8080, 8880],
      },
      'QUIC': {
        'ports': [443],
      },
    },
  }),
  if (ipv6 && mode != RootProxyMode.tun)
    const PatchEntry.append(['listeners'], [
      {
        'name': 'fhclash-tproxy-v6',
        'type': 'tproxy',
        'listen': '::',
        'port': 7895,
        'udp': true,
      },
    ]),
  const PatchEntry.replace(['allow-lan'], true),
  const PatchEntry.replace(['tun', 'enable'], false),
];

ApplyProfile withRootPatch(
  ApplyProfile profile,
  RootProxyMode mode, {
  bool ipv6 = false,
}) {
  return switch (profile) {
    ComposeProfile(:final recipe) => ComposeProfile(
      recipe.withPatch(
        [...recipe.patch, ...rootPatchEntries(mode, ipv6: ipv6)],
        hostEffects: true,
      ),
    ),
    FallbackProfile() => profile,
  };
}

Recipe withRootRecipePatch(
  Recipe recipe,
  RootProxyMode mode, {
  bool ipv6 = false,
}) {
  return recipe.withPatch(
    [...recipe.patch, ...rootPatchEntries(mode, ipv6: ipv6)],
    hostEffects: true,
  );
}

class CoreRootService extends CoreBackend {
  final RootPlugin _plugin;
  final RootTcpFrameChannel _channel;
  final CoreClient _client;
  final StreamController<String> _crashes =
      StreamController<String>.broadcast();
  late final StreamSubscription<ChannelEvent> _eventSub;

  @override
  final CoreApi api;

  RootConfig _config;
  int _revision = 0;
  bool _connected = false;
  bool _closed = false;
  bool _intentionalDisconnect = false;

  CoreRootService._(
    this._plugin,
    this._channel,
    this._client,
    this.api,
    this._config,
  ) {
    _eventSub = _channel.events.listen((event) {
      if (event is ChannelDisconnected &&
          _connected &&
          !_closed &&
          !_intentionalDisconnect) {
        _connected = false;
        _crashes.add('Root 守护连接已断开');
      }
    });
  }

  factory CoreRootService.create({
    required RootPlugin plugin,
    RootConfig config = const RootConfig(),
  }) {
    final channel = RootTcpFrameChannel();
    final client = CoreClient(channel);
    return CoreRootService._(
      plugin,
      channel,
      client,
      RpcCoreApi(client),
      config,
    );
  }

  RootPlugin get plugin => _plugin;
  RootConfig get config => _config;
  int configStartedAt(RootRuntimeEndpoint endpoint) => endpoint.startedAt;

  void updateConfig(RootConfig config) {
    _config = config;
  }

  @override
  Stream<String> get crashes => _crashes.stream;

  @override
  int get lifecycleRevision => _revision;

  @override
  Future<CoreLifecycleResult> start() async {
    final rev = ++_revision;
    if (_connected) {
      return CoreLifecycleResult(
        revision: rev,
        outcome: CoreLifecycleOutcome.coalesced,
      );
    }
    await _plugin.applyAccessUids(await preferences.getRootAccess());
    final existing = await _plugin.getRuntimeEndpoint();
    if (existing != null &&
        existing.port > 0 &&
        (existing.activeMode == _config.mode ||
            (_config.mode == RootProxyMode.auto &&
                existing.activeMode != RootProxyMode.vpn))) {
      try {
        await _channel
            .connectEndpoint(existing)
            .timeout(const Duration(seconds: 3));
        await _client.ready();
        _connected = true;
        return CoreLifecycleResult(
          revision: rev,
          outcome: CoreLifecycleOutcome.applied,
        );
      } catch (_) {
        await _channel.disconnect();
      }
    }
    await _plugin.stopDaemon();
    final started = await _plugin.startDaemon(_config);
    if (!started) {
      throw StateError('无法启动 Root 守护进程，请确认已授予 Root 权限');
    }
    final endpoint = await _plugin.getRuntimeEndpoint();
    if (endpoint == null || endpoint.port <= 0) {
      throw StateError('未能读取 Root 守护进程连接信息');
    }
    await _channel.connectEndpoint(endpoint);
    await _client.ready();
    _connected = true;
    return CoreLifecycleResult(
      revision: rev,
      outcome: CoreLifecycleOutcome.applied,
    );
  }

  @override
  Future<CoreLifecycleResult> restart() async {
    _intentionalDisconnect = true;
    try {
      await _channel.disconnect();
      _connected = false;
    } finally {
      _intentionalDisconnect = false;
    }
    return start();
  }

  Future<bool> stopProxy() async {
    _intentionalDisconnect = true;
    try {
      await _channel.disconnect();
      _connected = false;
    } finally {
      _intentionalDisconnect = false;
    }
    return _plugin.stopDaemon();
  }

  @override
  Future<CoreLifecycleResult> close() async {
    final rev = ++_revision;
    _closed = true;
    _connected = false;
    await _eventSub.cancel();
    await _channel.close();
    await _client.close();
    await _crashes.close();
    return CoreLifecycleResult(
      revision: rev,
      outcome: CoreLifecycleOutcome.applied,
    );
  }
}
