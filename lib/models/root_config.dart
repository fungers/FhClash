import 'package:flutter/foundation.dart';

const int rootSelfMark = 0x1000000;
const int rootTproxyPort = 7894;
const String rootDnsListen = '0.0.0.0:1053';
const String rootConfigPrefsKey = 'fhclash_root_config';
const String rootAccessPrefsKey = 'fhclash_root_access';

enum RootProxyMode {
  auto,
  tproxy,
  tun,
  vpn;

  String get daemonArg => switch (this) {
    RootProxyMode.auto => 'auto',
    RootProxyMode.tproxy => 'tproxy',
    RootProxyMode.tun => 'tun',
    RootProxyMode.vpn => 'vpn',
  };

  bool get isRoot => this != RootProxyMode.vpn;

  String get label => switch (this) {
    RootProxyMode.auto => 'Root 智能模式（TPROXY 优先，自动降级 TUN）',
    RootProxyMode.tproxy => 'Root TPROXY 透明代理（无 VPN 图标）',
    RootProxyMode.tun => 'Root 原生 TUN（无 VPN 图标）',
    RootProxyMode.vpn => '传统 VPN 模式（无需 Root）',
  };

  static RootProxyMode fromString(String? raw) {
    return switch (raw?.toLowerCase()) {
      'tproxy' => RootProxyMode.tproxy,
      'tun' => RootProxyMode.tun,
      'vpn' => RootProxyMode.vpn,
      _ => RootProxyMode.auto,
    };
  }
}

@immutable
class RootConfig {
  final RootProxyMode mode;
  final bool bootAutoStart;
  final bool shareHotspot;
  final bool ipv6;
  final bool bypassPrivate;

  const RootConfig({
    this.mode = RootProxyMode.auto,
    this.bootAutoStart = false,
    this.shareHotspot = false,
    this.ipv6 = false,
    this.bypassPrivate = true,
  });

  RootConfig copyWith({
    RootProxyMode? mode,
    bool? bootAutoStart,
    bool? shareHotspot,
    bool? ipv6,
    bool? bypassPrivate,
  }) {
    return RootConfig(
      mode: mode ?? this.mode,
      bootAutoStart: bootAutoStart ?? this.bootAutoStart,
      shareHotspot: shareHotspot ?? this.shareHotspot,
      ipv6: ipv6 ?? this.ipv6,
      bypassPrivate: bypassPrivate ?? this.bypassPrivate,
    );
  }

  Map<String, Object?> toJson() => {
    'mode': mode.daemonArg,
    'bootAutoStart': bootAutoStart,
    'shareHotspot': shareHotspot,
    'ipv6': ipv6,
    'bypassPrivate': bypassPrivate,
  };

  factory RootConfig.fromJson(Map<String, Object?> json) {
    return RootConfig(
      mode: RootProxyMode.fromString(json['mode'] as String?),
      bootAutoStart: json['bootAutoStart'] as bool? ?? false,
      shareHotspot: json['shareHotspot'] as bool? ?? false,
      ipv6: json['ipv6'] as bool? ?? false,
      bypassPrivate: json['bypassPrivate'] as bool? ?? true,
    );
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is RootConfig &&
          other.mode == mode &&
          other.bootAutoStart == bootAutoStart &&
          other.shareHotspot == shareHotspot &&
          other.ipv6 == ipv6 &&
          other.bypassPrivate == bypassPrivate;

  @override
  int get hashCode =>
      Object.hash(mode, bootAutoStart, shareHotspot, ipv6, bypassPrivate);
}

enum RootAccessMode {
  all('all', '全部应用走代理'),
  whitelist('whitelist', '仅选中的应用走代理（白名单）'),
  blacklist('blacklist', '选中的应用直连，其余走代理（黑名单）');

  final String daemonArg;
  final String label;

  const RootAccessMode(this.daemonArg, this.label);

  static RootAccessMode fromString(String? raw) => switch (raw) {
    'whitelist' => RootAccessMode.whitelist,
    'blacklist' => RootAccessMode.blacklist,
    _ => RootAccessMode.all,
  };
}

@immutable
class RootAppInstance {
  final String packageName;
  final int uid;
  final int userId;
  final String label;
  final bool isSystem;

  const RootAppInstance({
    required this.packageName,
    required this.uid,
    required this.userId,
    required this.label,
    required this.isSystem,
  });

  factory RootAppInstance.fromMap(Map<Object?, Object?> map) {
    return RootAppInstance(
      packageName: map['packageName'] as String? ?? '',
      uid: map['uid'] as int? ?? 0,
      userId: map['userId'] as int? ?? 0,
      label: map['label'] as String? ?? '',
      isSystem: map['isSystem'] as bool? ?? false,
    );
  }
}

@immutable
class RootAccessConfig {
  final RootAccessMode mode;
  final List<int> uids;

  const RootAccessConfig({this.mode = RootAccessMode.all, this.uids = const []});

  RootAccessConfig copyWith({RootAccessMode? mode, List<int>? uids}) {
    return RootAccessConfig(mode: mode ?? this.mode, uids: uids ?? this.uids);
  }

  Map<String, Object?> toJson() => {
    'mode': mode.daemonArg,
    'uids': uids,
  };

  factory RootAccessConfig.fromJson(Map<String, Object?> json) {
    final rawUids = json['uids'];
    return RootAccessConfig(
      mode: RootAccessMode.fromString(json['mode'] as String?),
      uids: [
        if (rawUids is List)
          for (final item in rawUids)
            if (item is int) item,
      ],
    );
  }
}

@immutable
class RootEnvironment {
  final bool hasRoot;
  final bool tproxySupported;
  final bool tunSupported;
  final bool daemonRunning;
  final int? daemonPid;
  final RootProxyMode? activeMode;
  final int? startedAt;
  final bool bootAutoStart;
  final int appUid;

  const RootEnvironment({
    this.hasRoot = false,
    this.tproxySupported = false,
    this.tunSupported = false,
    this.daemonRunning = false,
    this.daemonPid,
    this.activeMode,
    this.startedAt,
    this.bootAutoStart = false,
    this.appUid = 0,
  });

  factory RootEnvironment.fromMap(Map<Object?, Object?> map) {
    final activeRaw = map['activeMode'] as String?;
    return RootEnvironment(
      hasRoot: map['hasRoot'] as bool? ?? false,
      tproxySupported: map['tproxySupported'] as bool? ?? false,
      tunSupported: map['tunSupported'] as bool? ?? false,
      daemonRunning: map['daemonRunning'] as bool? ?? false,
      daemonPid: map['daemonPid'] as int?,
      activeMode: activeRaw == null
          ? null
          : RootProxyMode.fromString(activeRaw),
      startedAt: map['startedAt'] as int?,
      bootAutoStart: map['bootAutoStart'] as bool? ?? false,
      appUid: map['appUid'] as int? ?? 0,
    );
  }
}

@immutable
class RootRuntimeEndpoint {
  final int pid;
  final int port;
  final String token;
  final RootProxyMode activeMode;
  final int startedAt;

  const RootRuntimeEndpoint({
    required this.pid,
    required this.port,
    required this.token,
    required this.activeMode,
    required this.startedAt,
  });

  factory RootRuntimeEndpoint.fromMap(Map<Object?, Object?> map) {
    return RootRuntimeEndpoint(
      pid: map['pid'] as int? ?? 0,
      port: map['port'] as int? ?? 0,
      token: map['token'] as String? ?? '',
      activeMode: RootProxyMode.fromString(map['activeMode'] as String?),
      startedAt: map['startedAt'] as int? ?? 0,
    );
  }
}
