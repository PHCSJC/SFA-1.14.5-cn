#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Apply the China customisations to a clean SFA checkout.

Every edit is anchored on an exact upstream string and asserts that the anchor
appears exactly once. That is deliberate: if upstream renames a symbol, the
script stops at that file with a clear message instead of producing a checkout
that compiles but behaves differently.

Usage:  python3 patch.py <sfa-checkout>
"""
import os
import sys

EDITS = []


def edit(path, old, new, why):
    EDITS.append((path, old, new, why))


# ---------------------------------------------------------------- Path.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/constant/Path.kt",
    '''object Path {
    const val SETTINGS_DATABASE_PATH = "settings.db"
    const val PROFILES_DATABASE_PATH = "profiles.db"
}''',
    '''object Path {
    const val SETTINGS_DATABASE_PATH = "settings.db"
    const val PROFILES_DATABASE_PATH = "profiles.db"

    // Rule-sets bundled in the APK. They live directly in libbox's working
    // directory (getExternalFilesDir) so a profile can reference them by bare
    // file name and stay portable across reinstalls and devices.
    const val GEOIP_RULESET_FILE = "geoip-cn.srs"
    const val GEOIP_RULESET_ASSET = "geoip-cn.srs"
    const val GFW_RULESET_FILE = "gfwlist.srs"
    const val GFW_RULESET_ASSET = "gfwlist.srs"
}''',
    "declare the two bundled rule-sets",
)

# --------------------------------------------------------- SettingsKey.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/constant/SettingsKey.kt",
    '''    // cache
    const val STARTED_BY_USER = "started_by_user"''',
    '''    // bundled rule-sets: China IP (geoip-cn)
    const val GEOIP_AUTO_UPDATE_ENABLED = "geoip_auto_update_enabled"
    const val GEOIP_UPDATE_INTERVAL_HOURS = "geoip_update_interval_hours"
    const val GEOIP_LAST_UPDATE = "geoip_last_update"
    const val GEOIP_LAST_VERSION = "geoip_last_version"
    const val GEOIP_LAST_ERROR = "geoip_last_error"

    // bundled rule-sets: blocked domains (gfwlist)
    const val GFW_AUTO_UPDATE_ENABLED = "gfw_auto_update_enabled"
    const val GFW_UPDATE_INTERVAL_HOURS = "gfw_update_interval_hours"
    const val GFW_LAST_UPDATE = "gfw_last_update"
    const val GFW_LAST_VERSION = "gfw_last_version"
    const val GFW_LAST_ERROR = "gfw_last_error"

    // cache
    const val STARTED_BY_USER = "started_by_user"''',
    "settings rows for both rule-sets",
)

# ------------------------------------------------------------ Settings.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/database/Settings.kt",
    '''    var silentInstallEnabled by dataStore.boolean(SettingsKey.SILENT_INSTALL_ENABLED) { false }''',
    '''    var silentInstallEnabled by dataStore.boolean(SettingsKey.SILENT_INSTALL_ENABLED) { false }

    // Bundled rule-sets. Two independent stores so either can be updated or
    // frozen without touching the other.
    var geoipAutoUpdateEnabled by dataStore.boolean(SettingsKey.GEOIP_AUTO_UPDATE_ENABLED) { true }
    var geoipUpdateIntervalHours by dataStore.int(SettingsKey.GEOIP_UPDATE_INTERVAL_HOURS) { 72 }
    var geoipLastUpdate by dataStore.long(SettingsKey.GEOIP_LAST_UPDATE) { 0L }
    var geoipLastVersion by dataStore.string(SettingsKey.GEOIP_LAST_VERSION) { "" }
    var geoipLastError by dataStore.string(SettingsKey.GEOIP_LAST_ERROR) { "" }

    var gfwAutoUpdateEnabled by dataStore.boolean(SettingsKey.GFW_AUTO_UPDATE_ENABLED) { true }
    var gfwUpdateIntervalHours by dataStore.int(SettingsKey.GFW_UPDATE_INTERVAL_HOURS) { 72 }
    var gfwLastUpdate by dataStore.long(SettingsKey.GFW_LAST_UPDATE) { 0L }
    var gfwLastVersion by dataStore.string(SettingsKey.GFW_LAST_VERSION) { "" }
    var gfwLastError by dataStore.string(SettingsKey.GFW_LAST_ERROR) { "" }''',
    "settings properties for both rule-sets",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/database/Settings.kt",
    "    private suspend fun needVPNService(): Boolean {",
    "    suspend fun needVPNService(): Boolean {",
    "make needVPNService callable from the settings screen",
)

# ----------------------------------------------------------- BoxService.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''import io.nekohasekai.sfa.database.ProfileManager
import io.nekohasekai.sfa.database.Settings''',
    '''import io.nekohasekai.sfa.database.ProfileManager
import io.nekohasekai.sfa.database.Settings
import io.nekohasekai.sfa.geoip.GeoIPProfileInjector
import io.nekohasekai.sfa.geoip.GeoIPRuleSet
import io.nekohasekai.sfa.geoip.GfwListRuleSet''',
    "imports for the injector and both rule-sets",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''    private var lastProfileName = ""

    private suspend fun startService() {''',
    '''    private var lastProfileName = ""

    /**
     * Refreshes both bundled rule-sets in the background when their interval
     * has elapsed.
     *
     * The service is already running on the current data, so a failed download
     * is harmless: it is recorded for the settings screen and the next start
     * retries. We deliberately do not restart the service afterwards, because
     * swapping a rule-set under a live core is the same class of problem as
     * switching profiles at runtime.
     */
    private fun scheduleRuleSetUpdate() {
        if (GeoIPRuleSet.isUpdateDue()) {
            GlobalScope.launch(Dispatchers.IO) {
                GeoIPRuleSet.updateIfDue()
                    ?.onSuccess { Log.i(TAG, "geoip rule-set updated: $it bytes") }
                    ?.onFailure { Log.w(TAG, "geoip rule-set update failed: ${it.message}") }
            }
        }
        if (GfwListRuleSet.isUpdateDue()) {
            GlobalScope.launch(Dispatchers.IO) {
                GfwListRuleSet.updateIfDue()
                    ?.onSuccess { Log.i(TAG, "gfwlist rule-set updated: $it bytes") }
                    ?.onFailure { Log.w(TAG, "gfwlist rule-set update failed: ${it.message}") }
            }
        }
    }

    /**
     * Makes sure both bundled rule-sets exist, then rewrites the profile so
     * `geoip-cn` and `gfwlist` point at those local files.
     *
     * Keeping this out of the profile itself means the data can be refreshed
     * without touching the user's configuration, and a missing or corrupt
     * rule-set can never make sing-box abort after the tun device is up.
     *
     * An extraction failure leaves that one path empty, and the injector then
     * leaves the corresponding rule-set untouched rather than pointing it at a
     * file that does not exist.
     */
    private suspend fun prepareContent(rawContent: String): String {
        var geoipPath = ""
        var gfwPath = ""
        try {
            GeoIPRuleSet.ensureInstalled()
            geoipPath = GeoIPRuleSet.profilePath()
        } catch (e: Exception) {
            Log.w(TAG, "geoip rule-set unavailable, profile keeps its own reference", e)
        }
        try {
            GfwListRuleSet.ensureInstalled()
            gfwPath = GfwListRuleSet.profilePath()
        } catch (e: Exception) {
            Log.w(TAG, "gfwlist rule-set unavailable, profile keeps its own reference", e)
        }
        val injected = GeoIPProfileInjector.inject(rawContent, geoipPath, gfwPath)
        Log.i(
            TAG,
            "ruleset inject: geoip=$geoipPath(${GeoIPRuleSet.size()}) " +
                "gfw=$gfwPath(${GfwListRuleSet.size()}) " +
                "in=${rawContent.length} out=${injected.length} changed=${injected != rawContent}",
        )
        return injected
    }

    private suspend fun startService() {''',
    "add prepareContent and the scheduled updater",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''            val content = File(profile.typed.path).readText()
            if (content.isBlank()) {
                stopAndAlert(Alert.EmptyConfiguration)
                return
            }

            lastProfileName = profile.name''',
    '''            val rawContent = File(profile.typed.path).readText()
            if (rawContent.isBlank()) {
                stopAndAlert(Alert.EmptyConfiguration)
                return
            }
            val content = prepareContent(rawContent)

            lastProfileName = profile.name''',
    "rewrite the profile in startService",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''            notification.start()
        } catch (e: Exception) {
            stopAndAlert(Alert.StartService, e.message)''',
    '''            notification.start()
            scheduleRuleSetUpdate()
        } catch (e: Exception) {
            stopAndAlert(Alert.StartService, e.message)''',
    "kick the updater after a successful start",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''        val content = File(profile.typed.path).readText()
        if (content.isBlank()) {
            stopAndAlert(Alert.EmptyConfiguration)
            return
        }
        lastProfileName = profile.name''',
    '''        val rawContent = File(profile.typed.path).readText()
        if (rawContent.isBlank()) {
            stopAndAlert(Alert.EmptyConfiguration)
            return
        }
        val content = prepareContent(rawContent)
        lastProfileName = profile.name

        // Close any previous tun fd only AFTER the new config has been read
        // and prepared, so an unreadable/missing profile cannot tear down the
        // live tunnel prematurely.
        val staleTun = fileDescriptor
        if (staleTun != null) {
            runCatching { staleTun.close() }
                .onFailure { commandServer.setError("android: close stale tun: ${it.message}") }
            fileDescriptor = null
        }''',
    "rewrite the profile and close stale tun fd before startOrReloadService",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''            if (!service.hasPermission(wifiPermission)) {
                stopAndAlert(Alert.RequestLocationPermission)
                return
            }
        }
    }

    override fun getSystemProxyStatus(): SystemProxyStatus? {''',
    '''            if (!service.hasPermission(wifiPermission)) {
                stopAndAlert(Alert.RequestLocationPermission)
                return
            }
        }

        // Update the ongoing foreground notification title after switching
        // profiles on reload; upstream only updates `lastProfileName` in
        // memory, leaving the status bar stuck on the previous profile name.
        withContext(Dispatchers.Main) {
            notification.show(lastProfileName, R.string.status_started)
        }
    }

    override fun getSystemProxyStatus(): SystemProxyStatus? {''',
    "refresh notification title after serviceReload0 switches profile",
)

# ----------------------------------------------------------- Navigation.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/navigation/Navigation.kt",
    "import io.nekohasekai.sfa.compose.screen.settings.FDroidMirrorScreen",
    '''import io.nekohasekai.sfa.compose.screen.settings.FDroidMirrorScreen
import io.nekohasekai.sfa.compose.screen.settings.GeoIPSettingsScreen''',
    "import the rule-set settings screen",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/navigation/Navigation.kt",
    '''            ServiceSettingsScreen(navController = navController, serviceStatus = serviceStatus)
        }
''',
    '''            ServiceSettingsScreen(navController = navController, serviceStatus = serviceStatus)
        }

        composable(
            route = "settings/rulesets",
            enterTransition = slideInFromRight,
            exitTransition = slideOutToLeft,
            popEnterTransition = slideInFromLeft,
            popExitTransition = slideOutToRight,
        ) {
            GeoIPSettingsScreen(navController = navController)
        }
''',
    "register the settings/rulesets route",
)

# ------------------------------------------------------- SettingsScreen.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/settings/SettingsScreen.kt",
    "import androidx.compose.material.icons.outlined.Tune",
    '''import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Tune''',
    "icon for the rule-set entry",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/settings/SettingsScreen.kt",
    '''                    modifier = Modifier.clickable { navController.navigate("settings/service") },
                    colors =
                    ListItemDefaults.colors(
                        containerColor = Color.Transparent,
                    ),
                )
''',
    '''                    modifier = Modifier.clickable { navController.navigate("settings/service") },
                    colors =
                    ListItemDefaults.colors(
                        containerColor = Color.Transparent,
                    ),
                )

                // Bundled rule-sets: China IP (geoip-cn) and blocked domains
                // (gfwlist). Placed next to Service because both are things a
                // user touches when routing misbehaves.
                ListItem(
                    headlineContent = {
                        Text(
                            "Bundled rule-sets",
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    },
                    leadingContent = {
                        Icon(
                            imageVector = Icons.Outlined.Public,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                        )
                    },
                    modifier = Modifier.clickable { navController.navigate("settings/rulesets") },
                    colors =
                    ListItemDefaults.colors(
                        containerColor = Color.Transparent,
                    ),
                )
''',
    "add the rule-set entry to the settings list",
)

# ------------------------------------------------ PlatformInterfaceWrapper.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/PlatformInterfaceWrapper.kt",
    '''    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false''',
    '''    override fun underNetworkExtension(): Boolean = false

    // sing-box v1.14.9 added UnderAppStore() to libbox.PlatformInterface
    // (commit 62d6fd37, "Disable loopback address in App Store builds").
    // Every non-App-Store platform returns false; iOS builds compiled with
    // TESTFLIGHT return true and skip the loopback address.
    override fun underAppStore(): Boolean = false

    override fun includeAllNetworks(): Boolean = false''',
    "implement underAppStore, required by libbox 1.14.9",
)

# ------------------------------------------- PlatformInterfaceWrapper.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/PlatformInterfaceWrapper.kt",
    '''        override fun masterFD(): Int = masterPfd.fd

        override fun resize(rows: Int, cols: Int) {''',
    '''        override fun masterFD(): Int = masterPfd.fd

        // sing-box v1.14.11 added StderrFD() to libbox.ShellSession
        // (commit 56172814, "Separate stderr from stdout for non-interactive
        // Tailscale SSH commands"). The root session travels over AIDL
        // (IRootShellSession), which has no stderr descriptor to forward, so
        // report -1: the same value the Go side returns for PTY sessions,
        // where stdout and stderr share one descriptor.
        override fun stderrFD(): Int = -1

        override fun resize(rows: Int, cols: Int) {''',
    "implement stderrFD, required by libbox 1.14.11",
)

# ------------------------------------------------------ ProfileImportHandler.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/configuration/ProfileImportHandler.kt",
    '''import io.nekohasekai.sfa.database.TypedProfile
import kotlinx.coroutines.Dispatchers''',
    '''import io.nekohasekai.sfa.database.TypedProfile
import io.nekohasekai.sfa.geoip.GeoIPProfileInjector
import io.nekohasekai.sfa.geoip.GeoIPRuleSet
import io.nekohasekai.sfa.geoip.GfwListRuleSet
import kotlinx.coroutines.Dispatchers''',
    "import the rule-set injector for import-time validation",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/configuration/ProfileImportHandler.kt",
    '''            // Validate the JSON configuration using sing-box
            try {
                // Try to check the configuration
                Libbox.checkConfig(jsonContent)''',
    '''            // Validate the JSON configuration using sing-box.
            //
            // The rule-sets must exist and the profile must point at them
            // BEFORE checkConfig(), because checkConfig() runs the same
            // `initialize router` stage the service does: a relative `path`
            // such as "gfwlist.srs" is resolved against the libbox working
            // directory, and on a fresh install nothing has been extracted
            // there yet. Validating the raw text therefore fails with
            //     invalid sing-box configuration:
            //     initialize router: parse rule-set[0]:
            //     open .../gfwlist.srs: no such file or directory
            // even though the very same profile starts fine afterwards.
            val preparedContent = try {
                var geoipPath = ""
                var gfwPath = ""
                try {
                    GeoIPRuleSet.ensureInstalled()
                    geoipPath = GeoIPRuleSet.profilePath()
                } catch (_: Exception) {
                }
                try {
                    GfwListRuleSet.ensureInstalled()
                    gfwPath = GfwListRuleSet.profilePath()
                } catch (_: Exception) {
                }
                GeoIPProfileInjector.inject(jsonContent, geoipPath, gfwPath)
            } catch (_: Exception) {
                // Best effort: fall back to the raw text so a profile that
                // references no bundled rule-set still imports.
                jsonContent
            }
            try {
                // Try to check the configuration
                Libbox.checkConfig(preparedContent)''',
    "extract rule-sets before validating an imported profile",
)

# -------------------------------------------------------- gradle.properties
edit(
    "gradle.properties",
    "org.gradle.jvmargs=-Xmx8192m -Dfile.encoding=UTF-8",
    "org.gradle.jvmargs=-Xmx3g -XX:MaxMetaspaceSize=768m -Dfile.encoding=UTF-8",
    "GitHub runners OOM with an 8 GB heap",
)


def main():
    if len(sys.argv) != 2:
        print("usage: patch.py <sfa-checkout>")
        return 2
    root = sys.argv[1]
    if not os.path.isdir(os.path.join(root, "app/src/main")):
        print("ERROR: %s does not look like an SFA checkout" % root)
        return 2

    failures = []
    for path, old, new, why in EDITS:
        full = os.path.join(root, path)
        if not os.path.exists(full):
            print("FAIL %-58s file missing (%s)" % (path, why))
            failures.append((path, why))
            continue
        with open(full, encoding="utf-8") as f:
            text = f.read()
        n = text.count(old)
        if n != 1:
            print("FAIL %-58s anchor found %d times (%s)" % (os.path.basename(path), n, why))
            failures.append((path, why))
            continue
        with open(full, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace(old, new, 1))
        print("OK   %-58s %s" % (os.path.basename(path), why))

    if failures:
        print("")
        print("ERROR: %d of %d edit(s) failed; upstream most likely changed." % (len(failures), len(EDITS)))
        return 1
    print("")
    print("all %d edits applied" % len(EDITS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
