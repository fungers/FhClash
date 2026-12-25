import 'dart:async';
import 'dart:io';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/core.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/plugins/app.dart';
import 'package:fl_clash/plugins/service.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart';
import 'package:path/path.dart';

/// The lifecycle of the Core and its [api], with the few operations that
/// compose several calls or turn app models into API arguments.
class CoreController implements CoreBackend {
  CoreBackend _backend;
  final StreamController<String> _crashes =
      StreamController<String>.broadcast();
  StreamSubscription<String>? _crashSub;

  CoreController._(this._backend) {
    _listenCrashes();
  }

  void _listenCrashes() {
    unawaited(_crashSub?.cancel());
    _crashSub = _backend.crashes.listen(_crashes.add);
  }

  static CoreController? _instance;

  static CoreBackend _defaultBackend() =>
      system.isAndroid ? coreLib! : coreService!;

  factory CoreController() {
    return _instance ??= CoreController._(_defaultBackend());
  }

  @visibleForTesting
  CoreController.scoped(this._backend) {
    _listenCrashes();
  }

  @override
  CoreApi get api => _backend.api;

  @override
  Stream<String> get crashes => _crashes.stream;

  @override
  int get lifecycleRevision => _backend.lifecycleRevision;

  @override
  DesktopCoreSession? get session => _backend.session;

  @override
  bool get bindsSessions => _backend.bindsSessions;

  @override
  Object? Function() get helperDemand => _backend.helperDemand;

  @override
  set helperDemand(Object? Function() value) {
    _backend.helperDemand = value;
  }

  @override
  Future<CoreLifecycleResult> start() => _backend.start();

  @override
  Future<CoreLifecycleResult> restart() => _backend.restart();

  CoreBackend get backend => _backend;
  bool get usesRootDaemon => _backend is CoreRootService;

  Future<void> switchBackend(CoreBackend next) async {
    if (identical(_backend, next)) return;
    final old = _backend;
    _backend = next;
    _listenCrashes();
    if (old is CoreRootService) {
      await old.close();
    } else if (old is CoreLib) {
      await service?.stop().$2;
    }
  }

  @override
  Future<CoreLifecycleResult> close() async {
    await _crashSub?.cancel();
    await _crashes.close();
    return _backend.close();
  }

  static Future<void> ensureHomeDir() async {
    final homePath = await appPath.homeDirPath;
    final homeDir = Directory(homePath);
    final isExists = await homeDir.exists();
    if (!isExists) {
      await homeDir.create(recursive: true);
    }
    await system.grantHomeDirAccess(homePath);
  }

  static Future<void> initGeo() async {
    final homePath = await appPath.homeDirPath;
    const geoFileNameList = [MMDB, GEOSITE];
    try {
      for (final geoFileName in geoFileNameList) {
        final geoFile = File(join(homePath, geoFileName));
        final isExists = await geoFile.exists();
        if (isExists) {
          continue;
        }
        final asset = 'assets/data/$geoFileName';
        // rootBundle inflates the asset on the platform thread, which Android
        // shares with the UI: the files stall frames for over 100 ms.
        if (app case final app?) {
          await app.extractAsset(asset, geoFile.path);
          continue;
        }
        final data = await rootBundle.load(asset);
        final List<int> bytes = data.buffer.asUint8List();
        await geoFile.writeAsBytes(bytes, flush: true);
      }
    } catch (e) {
      commonPrint.log(
        'Failed to initialize geo data: $e',
        logLevel: LogLevel.error,
      );
      rethrow;
    }
  }

  Service? get androidService => switch (_backend) {
    final CoreLib lib => lib.androidService,
    _ => null,
  };

  CoreRootService? get rootService => switch (_backend) {
    final CoreRootService root => root,
    _ => null,
  };

  Future<void> init(int version) async {
    await ensureHomeDir();
    await initGeo();
    await api.init(home: await appPath.homeDirPath, sdkInt: version);
  }

  Future<void> adoptSharedState(SharedState state) async {
    final backend = _backend;
    if (backend is CoreLib) {
      await backend.androidService.syncState(state);
    }
  }

  /// An age-encrypted config is rewritten in place into its plaintext, and a
  /// share-link list into a config of its proxies.
  Future<String?> validateProfile(
    String path, [
    String ageSecretKey = '',
  ]) async {
    final file = File(path);
    if (await file.isAgeEncrypted) {
      if (ageSecretKey.isEmpty) {
        throw const AgeSecretKeyRequiredException();
      }
      final plain = await api.decryptConfig(path, ageSecretKey);
      await file.safeWriteAsString(plain.text ?? '');
    }
    final issue = await validateConfig(path);
    if (issue == null) {
      return null;
    }
    final List<Map<String, dynamic>> proxies;
    try {
      proxies = await api.convertSubscription(path);
    } on Exception {
      return issue;
    }
    if (proxies.isEmpty) {
      return issue;
    }
    await file.safeWriteAsString(await encodeYamlTask({'proxies': proxies}));
    return validateConfig(path);
  }

  /// Only whether the Core reads it as a config: scripts and overrides run on
  /// a saved profile before it applies, so whether it applies is the apply's.
  Future<String?> validateConfig(String path) async {
    try {
      await api.previewProfile(Recipe(source: path), document: true);
      return null;
    } on CoreMethodException catch (error) {
      if (error.kind != 'rejected') rethrow;
      return error.message;
    }
  }

  Future<Map<int, String>> validateProxies(List<Map<String, dynamic>> proxies) {
    if (proxies.isEmpty) {
      return Future.value(const {});
    }
    return api.validateProxies(proxies);
  }

  Future<Map<int, String>> validateFilters(List<String> filters) {
    if (filters.isEmpty) {
      return Future.value(const {});
    }
    return api.validateFilters(filters);
  }

  Future<List<String>> encodeShareLinks(List<Map<String, dynamic>> proxies) {
    if (proxies.isEmpty) {
      return Future.value(const []);
    }
    return api.encodeLinks(proxies);
  }

  Future<List<List<Map<String, dynamic>>>> decodeShareLinks(
    List<String> lines,
  ) {
    if (lines.isEmpty) {
      return Future.value(const []);
    }
    return api.decodeLinks(lines);
  }

  Future<String?> validateConfigWithData(List<int> data) async {
    final path = await appPath.coreTempFilePath;
    final file = File(path);
    try {
      await file.safeWriteAsBytes(data);
      return await validateConfig(path);
    } finally {
      await file.safeDelete();
    }
  }

  Future<List<ConfigWarning>> getConfigWarnings() async {
    final warnings = await api.lastWarnings();
    return warnings.map(warningOf).toList();
  }

  /// Throws what the apply threw. A preload that failed beside an apply that
  /// took is returned with its result, so the caller settles the apply first.
  Future<({ConfigApplyResult result, (Object, StackTrace)? preloadFailure})>
  setupConfig({
    required ApplyProfile profile,
    required Map<String, String> selection,
    required CoreOptions options,
    required HostSettings host,
    required TailscaleInbound tailscaleInbound,
    Future<void> Function()? preloadInvoke,
    int? generation,
  }) async {
    final effectiveProfile = switch (_backend) {
      final CoreRootService root => withRootPatch(
        profile,
        root.config.mode,
        ipv6: root.config.ipv6,
      ),
      _ => profile,
    };
    final apply = api.applyConfig(
      profile: effectiveProfile,
      selection: selection,
      options: coreOptionsArgOf(options),
      host: host,
      tailscaleInbound: tailscaleInbound.toJson(),
      generation: generation,
    );
    try {
      final (result, _) = await (
        apply,
        preloadInvoke?.call() ?? Future<void>.value(),
      ).wait;
      return (result: result, preloadFailure: null);
    } on ParallelWaitError<Object?, (AsyncError?, AsyncError?)> catch (error) {
      final (applyError, preloadError) = error.errors;
      if (applyError == null) {
        final (result, _) = error.values as (ConfigApplyResult?, void);
        return (
          result: result!,
          preloadFailure: (preloadError!.error, preloadError.stackTrace),
        );
      }
      if (preloadError != null) {
        commonPrint.log(
          'preload failed alongside config apply: ${compactError(preloadError.error)}',
          logLevel: coreFailureLogLevel(preloadError.error),
        );
      }
      Error.throwWithStackTrace(applyError.error, applyError.stackTrace);
    }
  }

  Future<int> updateConfig(ConfigPatch patch, {int? generation}) =>
      api.patchConfig(_withRootLivePatch(patch), generation: generation);

  ConfigPatch _withRootLivePatch(ConfigPatch patch) {
    final root = rootService;
    if (root == null) return patch;
    return ConfigPatch(
      tun: const TunPatchArg(enable: false, autoRoute: false),
      allowLan: true,
      mixedPort: patch.mixedPort,
      findProcessMode: patch.findProcessMode,
      mode: patch.mode,
      logLevel: patch.logLevel,
      ipv6: root.config.ipv6,
      tcpConcurrent: patch.tcpConcurrent,
      host: patch.host,
      unifiedDelay: patch.unifiedDelay,
      authentication: patch.authentication,
      geoAutoUpdate: patch.geoAutoUpdate,
      geoUpdateInterval: patch.geoUpdateInterval,
      geoxUrl: patch.geoxUrl,
      options: patch.options,
    );
  }

  Future<ProfilePreview> previewProfile(
    Recipe recipe, {
    bool document = false,
  }) => api.previewProfile(
    switch (_backend) {
      final CoreRootService root =>
        withRootRecipePatch(
          recipe,
          root.config.mode,
          ipv6: root.config.ipv6,
        ),
      _ => recipe,
    },
    document: document,
  );
}

final coreController = CoreController();
