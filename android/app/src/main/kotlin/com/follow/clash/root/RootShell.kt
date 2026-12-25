package com.follow.clash.root

import android.content.Context
import android.os.Process
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

object RootShell {
    const val WORK_DIR = "/data/adb/fhclash"
    const val BOOT_SCRIPT = "/data/adb/service.d/99-fhclash-root.sh"
    private const val DAEMON_LIB = "libfhclash_daemon.so"
    private const val DEFAULT_TIMEOUT_SEC = 10L

    data class CommandResult(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    ) {
        val ok: Boolean get() = exitCode == 0
    }

    fun daemonPath(context: Context): String =
        File(context.applicationInfo.nativeLibraryDir, DAEMON_LIB).absolutePath

    fun execRoot(command: String, timeoutSec: Long = DEFAULT_TIMEOUT_SEC): CommandResult {
        val su = findSuBinary() ?: return CommandResult(127, "", "su not found")
        return try {
            val process = ProcessBuilder(su, "-c", command).start()
            val stdout = StringBuilder()
            val stderr = StringBuilder()
            val outThread = Thread { process.inputStream.bufferedReader().use { stdout.append(it.readText()) } }
            val errThread = Thread { process.errorStream.bufferedReader().use { stderr.append(it.readText()) } }
            outThread.start()
            errThread.start()
            val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return CommandResult(124, stdout.toString().trim(), "timeout")
            }
            outThread.join(1000)
            errThread.join(1000)
            CommandResult(process.exitValue(), stdout.toString().trim(), stderr.toString().trim())
        } catch (error: Exception) {
            CommandResult(1, "", error.message.orEmpty())
        }
    }

    fun hasRoot(): Boolean {
        val res = execRoot("id -u", timeoutSec = 5L)
        return res.ok && res.stdout.trim() == "0"
    }

    fun probe(context: Context): JSONObject {
        val bin = daemonPath(context)
        val res = execRoot("${shellQuote(bin)} probe", timeoutSec = 8L)
        return if (res.ok && res.stdout.startsWith("{")) {
            runCatching { JSONObject(res.stdout) }.getOrElse { defaultProbe() }
        } else {
            defaultProbe()
        }
    }

    fun status(context: Context): JSONObject {
        val bin = daemonPath(context)
        val res = execRoot("${shellQuote(bin)} status --work-dir ${shellQuote(WORK_DIR)}", timeoutSec = 8L)
        return if (res.ok && res.stdout.startsWith("{")) {
            runCatching { JSONObject(res.stdout) }.getOrElse { defaultStatus() }
        } else {
            defaultStatus()
        }
    }

    fun startDaemon(
        context: Context,
        mode: String,
        ipv6: Boolean,
        shareHotspot: Boolean,
        bypassPrivate: Boolean,
        appHome: String = "",
    ): Boolean {
        val bin = daemonPath(context)
        val appUid = Process.myUid()
        val args = buildList {
            add(shellQuote(bin))
            add("serve")
            add("--work-dir")
            add(shellQuote(WORK_DIR))
            add("--app-uid")
            add(appUid.toString())
            add("--mode")
            add(shellQuote(mode))
            if (ipv6) add("--ipv6")
            if (shareHotspot) add("--share-hotspot")
            if (!bypassPrivate) add("--no-bypass-private")
            if (appHome.isNotEmpty()) {
                add("--app-home")
                add(shellQuote(appHome))
            }
        }.joinToString(" ")
        val cmd = buildString {
            append("mkdir -p $WORK_DIR/run $WORK_DIR/logs $WORK_DIR/home && ")
            append("rm -f $WORK_DIR/run/intentional_stop && ")
            append("${shellQuote(bin)} stop --work-dir ${shellQuote(WORK_DIR)} && ")
            append("chmod 755 ${shellQuote(bin)} && ")
            append("nohup $args </dev/null >>$WORK_DIR/logs/daemon.log 2>&1 &")
        }
        if (!execRoot(cmd, timeoutSec = 10L).ok) return false
        repeat(25) {
            Thread.sleep(150)
            if (getRuntimeEndpoint() != null) return true
        }
        return status(context).optBoolean("running", false)
    }

    fun stopDaemon(context: Context): Boolean {
        val bin = daemonPath(context)
        val res = execRoot(
            "touch $WORK_DIR/run/intentional_stop; " +
                "${shellQuote(bin)} stop --work-dir ${shellQuote(WORK_DIR)}; true",
            timeoutSec = 20L,
        )
        return res.ok
    }

    fun cleanupRules(context: Context): Boolean {
        val bin = daemonPath(context)
        return execRoot("${shellQuote(bin)} cleanup", timeoutSec = 10L).ok
    }

    fun getRuntimeEndpoint(): JSONObject? {
        val res = execRoot("cat $WORK_DIR/run/runtime.json 2>/dev/null", timeoutSec = 5L)
        if (!res.ok || !res.stdout.startsWith("{")) return null
        return runCatching { JSONObject(res.stdout) }.getOrNull()
    }

    fun writeAccessControl(mode: String, uids: List<Int>): Boolean {
        val json = JSONObject().apply {
            put("mode", mode)
            put("uids", JSONArray(uids))
        }.toString()
        val encoded = shellQuote(json)
        val cmd = "mkdir -p $WORK_DIR/run && printf '%s' $encoded > $WORK_DIR/run/access_control.json"
        return execRoot(cmd, timeoutSec = 5L).ok
    }

    fun isBootAutoStartEnabled(): Boolean {
        val res = execRoot("[ -f $BOOT_SCRIPT ] && echo yes || echo no", timeoutSec = 5L)
        return res.ok && res.stdout.trim() == "yes"
    }

    fun setBootAutoStart(
        context: Context,
        enabled: Boolean,
        mode: String,
        ipv6: Boolean,
        shareHotspot: Boolean,
        bypassPrivate: Boolean,
        appHome: String = "",
    ): Boolean {
        if (!enabled) {
            return execRoot("rm -f $BOOT_SCRIPT $WORK_DIR/run/auto_start.flag", timeoutSec = 5L).ok
        }
        val bin = daemonPath(context)
        val appUid = Process.myUid()
        val flags = buildList {
            add("--work-dir")
            add(WORK_DIR)
            add("--app-uid")
            add(appUid.toString())
            add("--mode")
            add(mode)
            if (ipv6) add("--ipv6")
            if (shareHotspot) add("--share-hotspot")
            if (!bypassPrivate) add("--no-bypass-private")
            if (appHome.isNotEmpty()) {
                add("--app-home")
                add(shellQuote(appHome))
            }
        }.joinToString(" ")
        val script = """
            #!/system/bin/sh
            MODDIR=$WORK_DIR
            BIN=${shellQuote(bin)}
            touch "${'$'}MODDIR/run/auto_start.flag" 2>/dev/null || mkdir -p "${'$'}MODDIR/run" && touch "${'$'}MODDIR/run/auto_start.flag"
            rm -f "${'$'}MODDIR/run/intentional_stop"
            [ -x "${'$'}BIN" ] || exit 0
            i=0
            while [ "${'$'}i" -lt 60 ]; do
              if ip -4 route show table main 2>/dev/null | grep -q '^default '; then
                break
              fi
              sleep 1
              i=${'$'}((i + 1))
            done
            mkdir -p "${'$'}MODDIR/run" "${'$'}MODDIR/logs" "${'$'}MODDIR/home"
            is_daemon_running() {
              for c in /proc/[0-9]*/cmdline; do
                if tr '\\0' ' ' < "${'$'}c" 2>/dev/null | grep -q "libfhclash_daemon\.so.*serve"; then
                  return 0
                fi
              done
              return 1
            }
            nohup "${'$'}BIN" serve $flags </dev/null >>"${'$'}MODDIR/logs/daemon.log" 2>&1 &
            (
              sleep 20
              if [ -f "${'$'}MODDIR/run/intentional_stop" ]; then exit 0; fi
              n=0
              while [ "${'$'}n" -lt 3 ]; do
                if is_daemon_running; then
                  sleep 30
                  n=0
                  continue
                fi
                n=${'$'}((n + 1))
                if [ -f "${'$'}MODDIR/run/intentional_stop" ]; then exit 0; fi
                sleep 5
                if [ -f "${'$'}MODDIR/run/intentional_stop" ]; then exit 0; fi
                nohup "${'$'}BIN" serve $flags </dev/null >>"${'$'}MODDIR/logs/daemon.log" 2>&1 &
                sleep 15
              done
              if ! is_daemon_running; then
                "${'$'}BIN" cleanup >/dev/null 2>&1
              fi
            ) </dev/null >/dev/null 2>&1 &
        """.trimIndent()
        val cmd = "mkdir -p /data/adb/service.d && printf '%s\\n' ${shellQuote(script)} > $BOOT_SCRIPT && chmod 755 $BOOT_SCRIPT"
        return execRoot(cmd, timeoutSec = 6L).ok
    }

    fun isRootModeActive(): Boolean {
        val runtime = getRuntimeEndpoint() ?: return false
        val pid = runtime.optInt("pid", 0)
        if (pid <= 0) return false
        return execRoot("kill -0 $pid 2>/dev/null", timeoutSec = 3L).ok
    }

    fun writeUidsAccessControl(mode: String, uids: List<Int>): Boolean {
        if (!writeAccessControl(mode, uids)) return false
        reloadDaemonRules()
        return true
    }

    fun reloadDaemonRules(): Boolean {
        val res = execRoot(
            "pid=$(cat $WORK_DIR/run/daemon.pid 2>/dev/null) && [ -n \"\$pid\" ] && kill -HUP \$pid",
            timeoutSec = 5L,
        )
        return res.ok
    }

    data class AppInstance(
        val packageName: String,
        val uid: Int,
        val userId: Int,
        val label: String,
        val isSystem: Boolean,
    )

    fun listAppInstances(context: Context): List<JSONObject> {
        val usersRes = execRoot("pm list users 2>/dev/null", timeoutSec = 6L)
        val userIds = RootUidResolver.parseUserIds(usersRes.stdout).ifEmpty { listOf(0) }
        val labelMap = HashMap<Pair<Int, String>, Pair<String, Boolean>>()
        val pm = context.packageManager
        val flags = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            android.content.pm.PackageManager.ApplicationInfoFlags.of(
                android.content.pm.PackageManager.GET_META_DATA.toLong(),
            )
        } else {
            @Suppress("DEPRECATION")
            null
        }
        val installed = if (flags != null) {
            pm.getInstalledApplications(flags)
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
        }
        for (info in installed) {
            val label = runCatching { info.loadLabel(pm).toString() }.getOrDefault(info.packageName)
            val isSystem = (info.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            labelMap[0 to info.packageName] = label to isSystem
        }
        val rows = ArrayList<JSONObject>()
        val seen = HashSet<Int>()
        for (userId in userIds) {
            val res = execRoot(
                "pm list packages -U --user $userId 2>/dev/null",
                timeoutSec = 8L,
            )
            if (!res.ok) continue
            for (line in res.stdout.lineSequence()) {
                val parsed = RootUidResolver.parsePackageUidLine(line) ?: continue
                val pkg = parsed.first
                val uid = parsed.second
                if (!seen.add(uid)) continue
                val appId = uid % 100000
                if (appId < 10000) continue
                val meta = labelMap[0 to pkg]
                val baseLabel = meta?.first ?: pkg
                val label = if (userId != 0) "$baseLabel（分身 U$userId）" else baseLabel
                rows.add(
                    JSONObject().apply {
                        put("packageName", pkg)
                        put("uid", uid)
                        put("userId", userId)
                        put("label", label)
                        put("isSystem", meta?.second ?: false)
                    },
                )
            }
        }
        return rows.sortedWith(compareBy({ it.getInt("userId") }, { it.getString("label") }))
    }

    private fun findSuBinary(): String? {
        val candidates = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
            "su",
        )
        return candidates.firstOrNull { path ->
            path == "su" || File(path).canExecute()
        }
    }

    private fun defaultProbe(): JSONObject = JSONObject().apply {
        put("isRoot", false)
        put("tproxySupported", false)
        put("tunSupported", false)
        put("iptablesAvailable", false)
        put("ip6tablesAvailable", false)
        put("recommendedMode", "tun")
    }

    private fun defaultStatus(): JSONObject = JSONObject().apply {
        put("running", false)
        put("tproxySupported", false)
        put("tunSupported", false)
    }

    private fun shellQuote(value: String): String =
        "'${value.replace("'", "'\"'\"'")}'"
}
