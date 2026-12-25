package com.follow.clash.root

object RootUidResolver {
    /**
     * Resolves package names across all Android user profiles (including cloned/dual apps).
     */
    fun resolveUidsForPackages(packages: Set<String>): List<Int> {
        if (packages.isEmpty()) return emptyList()
        val found = linkedSetOf<Int>()
        val usersRes = RootShell.execRoot("pm list users 2>/dev/null", timeoutSec = 5L)
        val userIds = parseUserIds(usersRes.stdout).ifEmpty { listOf(0) }
        for (userId in userIds) {
            val res = RootShell.execRoot(
                "cmd package list packages -U --user $userId 2>/dev/null",
                timeoutSec = 6L,
            )
            if (!res.ok) continue
            for (line in res.stdout.lineSequence()) {
                val parsed = parsePackageUidLine(line) ?: continue
                if (parsed.first in packages) {
                    found.add(parsed.second)
                }
            }
        }
        if (found.isEmpty()) {
            val listRes = RootShell.execRoot("cat /data/system/packages.list 2>/dev/null", timeoutSec = 5L)
            if (listRes.ok) {
                for (line in listRes.stdout.lineSequence()) {
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 2 && parts[0] in packages) {
                        parts[1].toIntOrNull()?.let(found::add)
                    }
                }
            }
        }
        return found.toList().sorted()
    }

    internal fun parseUserIds(output: String): List<Int> {
        val regex = Regex("""UserInfo\{(\d+):""")
        return regex.findAll(output).mapNotNull { it.groupValues[1].toIntOrNull() }.distinct().toList()
    }

    internal fun parsePackageUidLine(line: String): Pair<String, Int>? {
        val trimmed = line.trim()
        if (!trimmed.startsWith("package:")) return null
        val match = Regex("""package:([^\s]+)\s+uid:(\d+)""").find(trimmed) ?: return null
        val uid = match.groupValues[2].toIntOrNull() ?: return null
        return match.groupValues[1] to uid
    }
}
