import 'dart:convert';

import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/plugins/root.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

class RootConfigNotifier extends Notifier<RootConfig> {
  @override
  RootConfig build() {
    _load();
    return const RootConfig();
  }

  Future<void> _load() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(rootConfigPrefsKey);
    if (raw == null || raw.isEmpty) {
      return;
    }
    try {
      final map = json.decode(raw) as Map<String, Object?>;
      state = RootConfig.fromJson(map);
    } catch (_) {}
  }

  Future<void> _save(RootConfig next) async {
    state = next;
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(rootConfigPrefsKey, json.encode(next.toJson()));
  }

  Future<void> setMode(RootProxyMode mode) async {
    await _save(state.copyWith(mode: mode));
  }

  Future<void> setBootAutoStart(bool enabled) async {
    await _save(state.copyWith(bootAutoStart: enabled));
    final plugin = rootPlugin;
    if (plugin != null) {
      await plugin.setBootAutoStart(state, enabled);
    }
    await ref.read(rootEnvironmentProvider.notifier).refresh();
  }

  Future<void> setShareHotspot(bool enabled) async {
    await _save(state.copyWith(shareHotspot: enabled));
  }

  Future<void> setIpv6(bool enabled) async {
    await _save(state.copyWith(ipv6: enabled));
  }

  Future<void> setBypassPrivate(bool enabled) async {
    await _save(state.copyWith(bypassPrivate: enabled));
  }

  Future<bool> syncAccessControl(AccessControlProps props) async {
    final plugin = rootPlugin;
    if (plugin == null) {
      return false;
    }
    if (!props.enable) {
      return plugin.syncAccessControl(mode: 'all', packages: const []);
    }
    final isWhitelist = props.mode == AccessControlMode.acceptSelected;
    final packages = isWhitelist ? props.acceptList : props.rejectList;
    return plugin.syncAccessControl(
      mode: isWhitelist ? 'whitelist' : 'blacklist',
      packages: packages,
    );
  }
}

final rootConfigProvider = NotifierProvider<RootConfigNotifier, RootConfig>(
  RootConfigNotifier.new,
);

class RootEnvironmentNotifier extends Notifier<AsyncValue<RootEnvironment>> {
  @override
  AsyncValue<RootEnvironment> build() {
    final plugin = rootPlugin;
    if (plugin == null) {
      return const AsyncData(RootEnvironment());
    }
    Future<void>.microtask(refresh);
    return const AsyncLoading();
  }

  Future<void> refresh() async {
    final plugin = rootPlugin;
    if (plugin == null) {
      state = const AsyncData(RootEnvironment());
      return;
    }
    try {
      final env = await plugin.checkEnvironment();
      state = AsyncData(env);
    } catch (error, stackTrace) {
      state = AsyncError(error, stackTrace);
    }
  }

  Future<bool> startDaemon() async {
    final plugin = rootPlugin;
    if (plugin == null) {
      return false;
    }
    final config = ref.read(rootConfigProvider);
    final ok = await plugin.startDaemon(config);
    await refresh();
    return ok;
  }

  Future<bool> stopDaemon() async {
    final plugin = rootPlugin;
    if (plugin == null) {
      return false;
    }
    final ok = await plugin.stopDaemon();
    await refresh();
    return ok;
  }

  Future<bool> cleanupRules() async {
    final plugin = rootPlugin;
    if (plugin == null) {
      return false;
    }
    final ok = await plugin.cleanupRules();
    await refresh();
    return ok;
  }
}

final rootEnvironmentProvider =
    NotifierProvider<RootEnvironmentNotifier, AsyncValue<RootEnvironment>>(
      RootEnvironmentNotifier.new,
    );
