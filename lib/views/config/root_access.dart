import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/root.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

class RootAccessView extends ConsumerStatefulWidget {
  const RootAccessView({super.key});

  @override
  ConsumerState<RootAccessView> createState() => _RootAccessViewState();
}

class _RootAccessViewState extends ConsumerState<RootAccessView> {
  late RootAccessConfig _draft;
  String _query = '';
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _draft = ref.read(rootAccessProvider);
    Future<void>.microtask(() async {
      final saved = await preferences.getRootAccess();
      if (mounted) {
        setState(() {
          _draft = saved;
        });
      }
    });
  }

  bool get _dirty {
    final saved = ref.watch(rootAccessProvider);
    final a = [..._draft.uids]..sort();
    final b = [...saved.uids]..sort();
    if (_draft.mode != saved.mode || a.length != b.length) return true;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return true;
    }
    return false;
  }

  Future<void> _save() async {
    setState(() => _saving = true);
    await ref.read(rootAccessProvider.notifier).save(_draft);
    unawaited(ref.read(rootEnvironmentProvider.notifier).refresh());
    if (!mounted) return;
    setState(() => _saving = false);
    dialogs.showBanner('分应用与多开规则已热更新（无需重启）');
  }

  void _toggleUid(int uid) {
    setState(() {
      final next = Set<int>.from(_draft.uids);
      if (!next.add(uid)) {
        next.remove(uid);
      }
      _draft = _draft.copyWith(uids: next.toList()..sort());
    });
  }

  String _modeLabel(RootAccessMode mode) => switch (mode) {
    RootAccessMode.all => '全部应用走代理',
    RootAccessMode.whitelist => '仅选中的应用走代理（白名单）',
    RootAccessMode.blacklist => '选中的应用直连（黑名单）',
  };

  @override
  Widget build(BuildContext context) {
    final instancesAsync = ref.watch(rootAppInstancesProvider);
    final instances = instancesAsync.value ?? const <RootAppInstance>[];
    final query = _query.trim().toLowerCase();
    final filtered = query.isEmpty
        ? instances
        : instances
              .where(
                (item) =>
                    item.label.toLowerCase().contains(query) ||
                    item.packageName.toLowerCase().contains(query) ||
                    item.uid.toString() == query,
              )
              .toList();
    final isAll = _draft.mode == RootAccessMode.all;
    return Scaffold(
      title: '分应用与多开',
      isLoading: _saving,
      searchInBar: true,
      searchState: AppBarSearchState(
        onSearch: (value) => setState(() => _query = value),
      ),
      confirmationAction: _dirty
          ? IconButtonData(
              glyph: AppGlyphs.check,
              onPressed: _save,
              tooltip: '保存',
            )
          : null,
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ListItem.options(
                  title: const Text('分应用模式'),
                  options: RootAccessMode.values,
                  value: _draft.mode,
                  textBuilder: _modeLabel,
                  onChanged: (mode) => setState(() {
                    _draft = _draft.copyWith(mode: mode);
                  }),
                ),
                const SizedBox(height: 8),
                Text(
                  isAll
                      ? '当前对所有应用生效。切换模式后可精确勾选某一个分身实例。'
                      : '已选 ${_draft.uids.length} 个应用实例（含分身）· 共 ${instances.length} 个',
                ),
                const SizedBox(height: 8),
                TonalButton(
                  size: TonalButtonSize.bar,
                  label: '全选当前列表',
                  onPressed: isAll
                      ? null
                      : () => setState(() {
                          final next = Set<int>.from(_draft.uids)
                            ..addAll(filtered.map((e) => e.uid));
                          _draft = _draft.copyWith(
                            uids: next.toList()..sort(),
                          );
                        }),
                ),
              ],
            ),
          ),
          Expanded(
            child: instancesAsync.when(
              loading: () => const Center(child: Text('正在读取分身与应用列表...')),
              error: (error, _) => Center(
                child: Text('读取失败（请确认已授予 Root 权限）：$error'),
              ),
              data: (_) => filtered.isEmpty
                  ? const Center(child: Text('没有匹配的应用'))
                  : ListView.builder(
                      itemCount: filtered.length,
                      itemBuilder: (context, index) {
                        final item = filtered[index];
                        final checked = _draft.uids.contains(item.uid);
                        return ListItem.checkbox(
                          key: ValueKey(item.uid),
                          leading: PackageIcon(
                            packageName: item.packageName,
                            size: 44,
                          ),
                          title: Text(
                            item.label,
                            maxLines: 1,
                            style: const TextStyle(
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          subtitle: Text(
                            'UID ${item.uid} · ${item.packageName}',
                            maxLines: 1,
                            style: const TextStyle(
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          value: checked,
                          onChanged: isAll
                              ? null
                              : (_) => _toggleUid(item.uid),
                        );
                      },
                    ),
            ),
          ),
        ],
      ),
    );
  }
}
