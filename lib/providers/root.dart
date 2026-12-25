import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/plugins/root.dart';
import 'package:fl_clash/providers/action.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

class RootConfigNotifier extends Notifier<RootConfig> {
  @override
  RootConfig build() {
    Future<void>.microtask(_load);
    return const RootConfig();
  }

  Future<void> _load() async {
    await loadSaved();
  }

  Future<void> loadSaved() async {
    final saved = await preferences.getRootConfig();
    state = saved;
    final access = await preferences.getRootAccess();
    await rootPlugin?.applyAccessUids(access);
  }

  Future<void> _save(RootConfig next) async {
    state = next;
    await preferences.setRootConfig(next);
  }

  Future<void> setMode(RootProxyMode mode) async {
    final prev = state.mode;
    await _save(state.copyWith(mode: mode));
    if (prev == mode) return;
    if (!mode.isRoot) {
      await ref.read(rootEnvironmentProvider.notifier).stopDaemon();
      await rootPlugin?.cleanupRules();
      await ref.read(rootEnvironmentProvider.notifier).refresh();
    }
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
    await restartIfRunning();
  }

  Future<void> setIpv6(bool enabled) async {
    await _save(state.copyWith(ipv6: enabled));
    await restartIfRunning();
  }

  Future<void> setBypassPrivate(bool enabled) async {
    await _save(state.copyWith(bypassPrivate: enabled));
    await restartIfRunning();
  }

  Future<void> restartIfRunning() async {
    final env = ref.read(rootEnvironmentProvider).value;
    if (env == null || !env.daemonRunning) {
      return;
    }
    final notifier = ref.read(rootEnvironmentProvider.notifier);
    await notifier.stopDaemon();
    if (state.mode.isRoot) {
      await notifier.startDaemon();
      await ref.read(coreActionProvider.notifier).restartCore();
    }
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

class RootAccessNotifier extends Notifier<RootAccessConfig> {
  @override
  RootAccessConfig build() {
    Future<void>.microtask(_load);
    return const RootAccessConfig();
  }

  Future<void> _load() async {
    state = await preferences.getRootAccess();
  }

  Future<void> save(RootAccessConfig next) async {
    state = next;
    await preferences.setRootAccess(next);
    await rootPlugin?.applyAccessUids(next);
  }
}

final rootAccessProvider = NotifierProvider<RootAccessNotifier, RootAccessConfig>(
  RootAccessNotifier.new,
);

final rootAppInstancesProvider = FutureProvider<List<RootAppInstance>>((
  ref,
) async {
  final plugin = rootPlugin;
  if (plugin == null) return const <RootAppInstance>[];
  return plugin.listAppInstances();
});

final rootEnvironmentProvider =
    NotifierProvider<RootEnvironmentNotifier, AsyncValue<RootEnvironment>>(
      RootEnvironmentNotifier.new,
    );
