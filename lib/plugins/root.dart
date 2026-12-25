import 'package:fl_clash/common/constant.dart';
import 'package:fl_clash/common/path.dart';
import 'package:fl_clash/common/system.dart';
import 'package:fl_clash/models/root_config.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart';

class RootPlugin {
  final MethodChannel _channel;

  RootPlugin({@visibleForTesting MethodChannel? channel})
    : _channel = channel ?? const MethodChannel('$packageName/root');

  Future<RootEnvironment> checkEnvironment() async {
    final raw = await _channel.invokeMapMethod<Object?, Object?>(
      'checkEnvironment',
    );
    if (raw == null) {
      return const RootEnvironment();
    }
    return RootEnvironment.fromMap(raw);
  }

  Future<bool> startDaemon(RootConfig config) async {
    return await _channel.invokeMethod<bool>('startDaemon', {
          'mode': config.mode.daemonArg,
          'ipv6': config.ipv6,
          'shareHotspot': config.shareHotspot,
          'bypassPrivate': config.bypassPrivate,
          'appHome': await appPath.homeDirPath,
        }) ??
        false;
  }

  Future<bool> stopDaemon() async {
    return await _channel.invokeMethod<bool>('stopDaemon') ?? false;
  }

  Future<bool> cleanupRules() async {
    return await _channel.invokeMethod<bool>('cleanupRules') ?? false;
  }

  Future<RootRuntimeEndpoint?> getRuntimeEndpoint() async {
    final raw = await _channel.invokeMapMethod<Object?, Object?>(
      'getRuntimeEndpoint',
    );
    if (raw == null) {
      return null;
    }
    return RootRuntimeEndpoint.fromMap(raw);
  }

  Future<bool> setBootAutoStart(RootConfig config, bool enabled) async {
    return await _channel.invokeMethod<bool>('setBootAutoStart', {
          'enabled': enabled,
          'mode': config.mode.daemonArg,
          'ipv6': config.ipv6,
          'shareHotspot': config.shareHotspot,
          'bypassPrivate': config.bypassPrivate,
          'appHome': await appPath.homeDirPath,
        }) ??
        false;
  }

  Future<bool> syncAccessControl({
    required String mode,
    required List<String> packages,
  }) async {
    return await _channel.invokeMethod<bool>('syncAccessControl', {
          'mode': mode,
          'packages': packages,
        }) ??
        false;
  }
}

final rootPlugin = system.isAndroid ? RootPlugin() : null;
