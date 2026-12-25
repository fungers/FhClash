package com.follow.clash

import android.annotation.SuppressLint
import android.os.Build
import android.service.quicksettings.Tile
import com.follow.clash.common.QuickAction
import com.follow.clash.common.quickIntent
import com.follow.clash.common.toPendingIntent
import com.follow.clash.root.RootShell
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class TileService : android.service.quicksettings.TileService() {
    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        super.onStartListening()
        scope?.cancel()
        // Not Main.immediate: the state is published under the run lock, and updateTile calls the system.
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Main).also { scope ->
            scope.launch {
                val rootActive = withContext(Dispatchers.IO) { RootShell.isRootModeActive() }
                if (rootActive) {
                    updateTile(TileState.ACTIVE)
                }
                ServiceState.tileState.collect { tileState ->
                    val effective = if (tileState == TileState.INACTIVE && withContext(Dispatchers.IO) { RootShell.isRootModeActive() }) {
                        TileState.ACTIVE
                    } else {
                        tileState
                    }
                    updateTile(effective)
                }
            }
        }
    }

    // Always route through QuickActionActivity: startActivityAndCollapse is
    // what closes the shade, so toggling the service in place would leave
    // the panel open after a tap.
    override fun onClick() {
        super.onClick()
        val tileScope = scope ?: CoroutineScope(SupervisorJob() + Dispatchers.IO)
        tileScope.launch {
            val active = withContext(Dispatchers.IO) { RootShell.isRootModeActive() }
            if (active) {
                withContext(Dispatchers.IO) { RootShell.stopDaemon(applicationContext) }
                withContext(Dispatchers.Main) { updateTile(TileState.INACTIVE) }
            } else {
                withContext(Dispatchers.Main) { openQuickAction() }
            }
        }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
        super.onStopListening()
    }

    private fun updateTile(tileState: TileState) {
        qsTile?.apply {
            state = when (tileState) {
                TileState.ACTIVE -> Tile.STATE_ACTIVE
                TileState.INACTIVE -> Tile.STATE_INACTIVE
                TileState.UNAVAILABLE -> Tile.STATE_UNAVAILABLE
            }
            updateTile()
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openQuickAction() {
        val intent = QuickAction.TOGGLE.quickIntent
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(intent.toPendingIntent)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
