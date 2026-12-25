package com.follow.clash.root

import android.content.Context
import android.os.Process
import com.follow.clash.common.Components
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.util.concurrent.Executors

class RootPlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    private lateinit var context: Context
    private lateinit var channel: MethodChannel
    private val executor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "fhclash-root").apply { isDaemon = true }
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        channel = MethodChannel(binding.binaryMessenger, "${Components.PACKAGE_NAME}/root")
        channel.setMethodCallHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        executor.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkEnvironment" -> executor.execute {
                val hasRoot = RootShell.hasRoot()
                val probe = if (hasRoot) RootShell.probe(context) else JSONObject()
                val status = if (hasRoot) RootShell.status(context) else JSONObject()
                val bootAutoStart = hasRoot && RootShell.isBootAutoStartEnabled()
                val payload = mapOf(
                    "hasRoot" to hasRoot,
                    "tproxySupported" to probe.optBoolean("tproxySupported", false),
                    "tunSupported" to probe.optBoolean("tunSupported", false),
                    "daemonRunning" to status.optBoolean("running", false),
                    "daemonPid" to if (status.has("pid") && !status.isNull("pid")) status.optInt("pid") else null,
                    "activeMode" to if (status.has("activeMode") && !status.isNull("activeMode")) status.optString("activeMode") else null,
                    "startedAt" to if (status.has("startedAt") && !status.isNull("startedAt")) status.optLong("startedAt") else null,
                    "bootAutoStart" to bootAutoStart,
                    "appUid" to Process.myUid(),
                )
                result.success(payload)
            }

            "startDaemon" -> executor.execute {
                val mode = call.argument<String>("mode") ?: "auto"
                val ipv6 = call.argument<Boolean>("ipv6") ?: false
                val shareHotspot = call.argument<Boolean>("shareHotspot") ?: false
                val bypassPrivate = call.argument<Boolean>("bypassPrivate") ?: true
                val appHome = call.argument<String>("appHome") ?: ""
                val ok = RootShell.startDaemon(context, mode, ipv6, shareHotspot, bypassPrivate, appHome)
                result.success(ok)
            }

            "stopDaemon" -> executor.execute {
                result.success(RootShell.stopDaemon(context))
            }

            "cleanupRules" -> executor.execute {
                result.success(RootShell.cleanupRules(context))
            }

            "getRuntimeEndpoint" -> executor.execute {
                val endpoint = RootShell.getRuntimeEndpoint()
                if (endpoint == null) {
                    result.success(null)
                } else {
                    result.success(
                        mapOf(
                            "pid" to endpoint.optInt("pid"),
                            "port" to endpoint.optInt("port"),
                            "token" to endpoint.optString("token"),
                            "activeMode" to endpoint.optString("activeMode"),
                            "startedAt" to endpoint.optLong("startedAt"),
                        ),
                    )
                }
            }

            "setBootAutoStart" -> executor.execute {
                val enabled = call.argument<Boolean>("enabled") ?: false
                val mode = call.argument<String>("mode") ?: "auto"
                val ipv6 = call.argument<Boolean>("ipv6") ?: false
                val shareHotspot = call.argument<Boolean>("shareHotspot") ?: false
                val bypassPrivate = call.argument<Boolean>("bypassPrivate") ?: true
                val appHome = call.argument<String>("appHome") ?: ""
                result.success(
                    RootShell.setBootAutoStart(context, enabled, mode, ipv6, shareHotspot, bypassPrivate, appHome),
                )
            }

            "syncAccessControl" -> executor.execute {
                val mode = call.argument<String>("mode") ?: "all"
                val packages = call.argument<List<String>>("packages").orEmpty().toSet()
                val explicitUids = call.argument<List<Int>>("uids")
                if (explicitUids != null) {
                    val ok = RootShell.writeUidsAccessControl(mode, explicitUids)
                    result.success(ok)
                    return@execute
                }
                val uids = RootUidResolver.resolveUidsForPackages(packages)
                val ok = RootShell.writeAccessControl(mode, uids)
                if (ok) RootShell.reloadDaemonRules()
                result.success(ok)
            }

            "listAppInstances" -> executor.execute {
                val list = RootShell.listAppInstances(context)
                val payload = list.map { obj ->
                    mapOf(
                        "packageName" to obj.getString("packageName"),
                        "uid" to obj.getInt("uid"),
                        "userId" to obj.getInt("userId"),
                        "label" to obj.getString("label"),
                        "isSystem" to obj.getBoolean("isSystem"),
                    )
                }
                result.success(payload)
            }

            "reloadDaemonRules" -> executor.execute {
                result.success(RootShell.reloadDaemonRules())
            }

            else -> result.notImplemented()
        }
    }

    companion object {
        fun register(engine: FlutterEngine) {
            engine.plugins.add(RootPlugin())
        }
    }
}
