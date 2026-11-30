package io.nekohasekai.sfa.compose.screen.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import io.nekohasekai.sfa.compose.topbar.LocalScaffoldPadding
import io.nekohasekai.sfa.compose.topbar.OverrideTopBar
import io.nekohasekai.sfa.database.Settings
import io.nekohasekai.sfa.geoip.GfwListRuleSet
import io.nekohasekai.sfa.geoip.GeoIPRuleSet
import io.nekohasekai.sfa.geoip.RuleSetStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Settings page for the two rule-sets bundled in the APK.
 *
 * `China IP` (`geoip-cn`) decides "resolved to a domestic address -> connect
 * directly". `Blocked domains` (`gfwlist`) decides "this hostname is blocked ->
 * go through the proxy without even resolving it locally".
 *
 * Both behave identically here: show the current data, allow a manual refresh,
 * allow resetting to the bundled copy, and toggle scheduled updates. A failed
 * refresh is reported inline and leaves the previous data in place.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeoIPSettingsScreen(navController: NavController) {
    OverrideTopBar {
        TopAppBar(
            title = { Text("Bundled rule-sets") },
            navigationIcon = {
                IconButton(onClick = { navController.popBackStack() }) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null)
                }
            },
        )
    }

    val scope = rememberCoroutineScope()
    val scaffoldPadding = LocalScaffoldPadding.current
    val timeFormat = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface)
            .verticalScroll(rememberScrollState())
            .padding(
                top = scaffoldPadding.calculateTopPadding() + 8.dp,
                bottom = scaffoldPadding.calculateBottomPadding() + 8.dp,
            ),
    ) {
        RuleSetCard(
            title = "China IP",
            subtitle = "geoip-cn - domestic addresses go direct",
            store = GeoIPRuleSet,
            timeFormat = timeFormat,
            scope = scope,
        )

        RuleSetCard(
            title = "Blocked domains",
            subtitle = "gfwlist - these hostnames go through the proxy",
            store = GfwListRuleSet,
            timeFormat = timeFormat,
            scope = scope,
        )

        Text(
            "Both rule-sets are bundled in the app, so a fresh install works without " +
                "network access. A failed update keeps the previous data. Profiles are " +
                "rewritten at start-up to read the local files, so editing a profile is " +
                "never required.",
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RuleSetCard(
    title: String,
    subtitle: String,
    store: RuleSetStore,
    timeFormat: SimpleDateFormat,
    scope: kotlinx.coroutines.CoroutineScope,
) {
    var busy by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf("") }
    var lastError by remember { mutableStateOf(store.lastErrorValue) }
    var sizeBytes by remember { mutableStateOf(store.size()) }
    var lastUpdate by remember { mutableStateOf(store.lastUpdateValue) }
    var lastVersion by remember { mutableStateOf(store.lastVersionValue) }
    var autoUpdate by remember { mutableStateOf(store.autoUpdateEnabled) }
    var intervalHours by remember { mutableStateOf(store.updateIntervalHours) }

    fun refreshUi() {
        sizeBytes = store.size()
        lastUpdate = store.lastUpdateValue
        lastVersion = store.lastVersionValue
        lastError = store.lastErrorValue
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
        ),
    ) {
        Column {
            ListItem(
                headlineContent = { Text(title) },
                supportingContent = {
                    Column {
                        Text(subtitle)
                        Text(
                            if (sizeBytes > 0) {
                                "%.1f KB".format(sizeBytes / 1024.0)
                            } else {
                                "not installed"
                            },
                        )
                        if (lastVersion.isNotEmpty()) {
                            Text("version $lastVersion")
                        }
                        if (lastUpdate > 0) {
                            Text("updated ${timeFormat.format(Date(lastUpdate))}")
                        }
                    }
                },
                leadingContent = {
                    Icon(
                        Icons.Outlined.Public,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                },
                modifier = Modifier.clip(RoundedCornerShape(topStart = 12.dp, topEnd = 12.dp)),
            )

            ListItem(
                headlineContent = { Text("Automatic updates") },
                supportingContent = {
                    Text(
                        if (autoUpdate) {
                            "Checks every ${intervalHours}h when the service starts"
                        } else {
                            "Disabled; data stays at the bundled version"
                        },
                    )
                },
                trailingContent = {
                    Switch(
                        checked = autoUpdate,
                        onCheckedChange = { enabled ->
                            autoUpdate = enabled
                            when (store) {
                                GeoIPRuleSet -> Settings.geoipAutoUpdateEnabled = enabled
                                GfwListRuleSet -> Settings.gfwAutoUpdateEnabled = enabled
                            }
                        },
                    )
                },
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(24, 72, 168).forEach { hours ->
                    OutlinedButton(
                        onClick = {
                            intervalHours = hours
                            when (store) {
                                GeoIPRuleSet -> Settings.geoipUpdateIntervalHours = hours
                                GfwListRuleSet -> Settings.gfwUpdateIntervalHours = hours
                            }
                        },
                        enabled = autoUpdate && !busy,
                    ) {
                        Text(
                            "${hours}h",
                            fontWeight = if (intervalHours == hours) FontWeight.Bold else FontWeight.Normal,
                        )
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        scope.launch {
                            busy = true
                            statusText = "downloading…"
                            val result = store.update()
                            refreshUi()
                            busy = false
                            statusText = result.fold(
                                onSuccess = { "updated (${it / 1024} KB)" },
                                onFailure = { "failed: ${it.message}" },
                            )
                        }
                    },
                    enabled = !busy,
                ) {
                    Text(if (busy) "Working…" else "Update now")
                }

                OutlinedButton(
                    onClick = {
                        scope.launch {
                            busy = true
                            statusText = "restoring bundled data…"
                            withContext(Dispatchers.IO) {
                                runCatching {
                                    store.file.delete()
                                    store.ensureInstalled()
                                }
                            }
                            refreshUi()
                            busy = false
                            statusText = "bundled data restored"
                        }
                    },
                    enabled = !busy,
                ) {
                    Text("Reset to bundled")
                }
            }

            if (statusText.isNotEmpty()) {
                Text(
                    statusText,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (lastError.isEmpty()) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.error
                    },
                )
            }

            if (lastError.isNotEmpty()) {
                Text(
                    "last error: $lastError",
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}
