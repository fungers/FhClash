import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/core.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/plugins/root.dart';
import 'package:fl_clash/providers/action.dart';
import 'package:fl_clash/providers/app.dart';
import 'package:fl_clash/providers/config.dart';
import 'package:fl_clash/providers/root.dart';
import 'package:fl_clash/state.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:riverpod_annotation/riverpod_annotation.dart';

part 'generated/core.g.dart';

final _activeRootBackendProvider =
    NotifierProvider<_ActiveRootBackendNotifier, CoreRootService?>(
      _ActiveRootBackendNotifier.new,
    );

class _ActiveRootBackendNotifier extends Notifier<CoreRootService?> {
  @override
  CoreRootService? build() => null;

  void set(CoreRootService? value) => state = value;
}

Future<void> applyRootBackendMode(
  RootProxyMode mode, {
  bool reconnect = false,
}) async {
  if (!system.isAndroid) return;
  final container = globalState.container;
  final current = container.read(coreHandlerProvider);
  var changed = false;
  if (mode.isRoot) {
    final config = container.read(rootConfigProvider);
    final existing = current.rootService;
    if (existing != null) {
      existing.updateConfig(config);
      return;
    }
    final next = CoreRootService.create(
      plugin: rootPlugin!,
      config: config,
    );
    await current.switchBackend(next);
    container.read(_activeRootBackendProvider.notifier).set(next);
    changed = true;
  } else if (current.rootService != null) {
    await current.switchBackend(coreLib!);
    container.read(_activeRootBackendProvider.notifier).set(null);
    await current.adoptSharedState(container.read(sharedStateProvider));
    changed = true;
  }
  if (changed && reconnect) {
    unawaited(container.read(coreActionProvider.notifier).startCore());
  }
}

@Riverpod(keepAlive: true)
CoreController coreHandler(Ref ref) {
  ref.listen(rootConfigProvider, (prev, next) {
    if (prev?.mode != next.mode) {
      unawaited(applyRootBackendMode(next.mode, reconnect: true));
    } else {
      ref.read(_activeRootBackendProvider)?.updateConfig(next);
    }
  });
  return coreController
    ..helperDemand = () =>
        ref.read(setupActionProvider.notifier).helperDemand();
}

@Riverpod(keepAlive: true)
bool separateCore(Ref ref) {
  final rootActive = ref.watch(
    rootConfigProvider.select((config) => config.mode.isRoot),
  );
  return coreLib == null || rootActive;
}

@Riverpod(keepAlive: true)
ConnectionBook connectionBook(Ref ref) => ConnectionBook();

@Riverpod(keepAlive: true)
CoreStateSync coreStateSync(Ref ref) => CoreStateSync();

@Riverpod(keepAlive: true)
ProxyWorker proxyWorker(Ref ref) {
  final worker = ProxyWorker();
  ref.onDispose(worker.close);
  return worker;
}
