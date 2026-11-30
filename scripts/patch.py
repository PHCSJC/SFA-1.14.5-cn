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
    '''class BoxService(private val service: Service, private val platformInterface: PlatformInterface) : CommandServerHandler {''',
    '''/**
 * Why the app must always exclude itself from the VPN
 * ---------------------------------------------------
 * With `auto_route`, sing-tun installs `ip rule ... fwmark 0x0/0x20000 lookup tun0`,
 * which sends every unmarked packet from every uid into the tun device. That
 * includes sing-box's own outbound sockets, because the core runs inside this
 * app's process and therefore carries this app's uid.
 *
 * The result is a routing loop: a `direct` outbound dials 123.129.x.x, the
 * kernel routes that packet back into tun0, the core receives its own
 * connection, routes it again, and so on. While the proxy is reachable the loop
 * eventually drains through the proxy so it looks merely slow; once the proxy
 * is dead the packet has nowhere to go and domestic sites stop working
 * entirely - which is exactly the bug this comment prevents.
 *
 * The loop only exists when the core is not excluded from the VPN. `exclude_package`
 * turns into `VpnService.Builder.addDisallowedApplication()`, so the app's own
 * sockets bypass the tun device and reach the network directly.
 *
 * Upstream SFA only sets that list in per-app-proxy mode, so with the default
 * settings the app was inside its own VPN. Adding the self-exclusion on the
 * non-per-app path closes the loop without changing what the user sees.
 */
class BoxService(private val service: Service, private val platformInterface: PlatformInterface) : CommandServerHandler {''',
    "document the self-exclusion rationale",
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
                GeoIPRuleSet.update()
                    .onSuccess { Log.i(TAG, "geoip rule-set updated: $it bytes") }
                    .onFailure { Log.w(TAG, "geoip rule-set update failed: ${it.message}") }
            }
        }
        if (GfwListRuleSet.isUpdateDue()) {
            GlobalScope.launch(Dispatchers.IO) {
                GfwListRuleSet.update()
                    .onSuccess { Log.i(TAG, "gfwlist rule-set updated: $it bytes") }
                    .onFailure { Log.w(TAG, "gfwlist rule-set update failed: ${it.message}") }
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
            geoipPath = GeoIPRuleSet.ensureInstalled().absolutePath
        } catch (e: Exception) {
            Log.w(TAG, "geoip rule-set unavailable, profile keeps its own reference", e)
        }
        try {
            gfwPath = GfwListRuleSet.ensureInstalled().absolutePath
        } catch (e: Exception) {
            Log.w(TAG, "gfwlist rule-set unavailable, profile keeps its own reference", e)
        }
        val injected = GeoIPProfileInjector.inject(rawContent, geoipPath, gfwPath)
        Log.i(
            TAG,
            "ruleset inject: geoip=$geoipPath(${GeoIPRuleSet.size()}) " +
                "gfw=$gfwPath(${GfwListRuleSet.size()}) " +
                "in=${rawContent.length} out=${injected.length} changed=${injected !== rawContent}",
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
    '''                            } else {
                                excludePackage =
                                    PlatformInterfaceWrapper.StringArray((appList - Application.application.packageName).iterator())
                            }
                        }
                    },''',
    '''                            } else {
                                excludePackage =
                                    PlatformInterfaceWrapper.StringArray((appList - Application.application.packageName).iterator())
                            }
                        } else {
                            // selfExcludeGuard: the app must always exclude itself,
                            // see the note above the class.
                            excludePackage = PlatformInterfaceWrapper.StringArray(
                                listOf(Application.application.packageName).iterator(),
                            )
                        }
                    },''',
    "self-exclusion on the startService path",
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
    '''    suspend fun serviceReload0() {
        val selectedProfileId = Settings.selectedProfile''',
    '''    suspend fun serviceReload0() {
        // A config containing a tun inbound cannot be hot-reloaded in place:
        // startOrReloadService() tears down the old core and asks the platform
        // for a new tunnel via OpenTun, which overwrites `fileDescriptor`
        // without closing the previous one. The orphaned fd keeps its read loop
        // draining the interface while its outbounds are already gone, so every
        // connection is RST or times out and the new tunnel never sees traffic.
        // Close the old tunnel first, exactly like serviceStop()/stopService().
        val staleTun = fileDescriptor
        if (staleTun != null) {
            runCatching { staleTun.close() }
                .onFailure { commandServer.setError("android: close stale tun: ${it.message}") }
            fileDescriptor = null
        }

        val selectedProfileId = Settings.selectedProfile''',
    "close the stale tun fd before reload",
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
        lastProfileName = profile.name''',
    "rewrite the profile in serviceReload0",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/bg/BoxService.kt",
    '''                        } else {
                            excludePackage = PlatformInterfaceWrapper.StringArray((appList - Application.application.packageName).iterator())
                        }
                    }
                },''',
    '''                        } else {
                            excludePackage = PlatformInterfaceWrapper.StringArray((appList - Application.application.packageName).iterator())
                        }
                    } else {
                        // selfExcludeGuard: the app must always exclude itself,
                        // see the note above the class.
                        excludePackage = PlatformInterfaceWrapper.StringArray(
                            listOf(Application.application.packageName).iterator(),
                        )
                    }
                },''',
    "self-exclusion on the reload path",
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

# ------------------------------------------------------ NewProfileScreen.kt
edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/configuration/NewProfileScreen.kt",
    '''import io.nekohasekai.sfa.compose.topbar.OverrideTopBar''',
    '''import io.nekohasekai.sfa.compose.topbar.OverrideTopBar

// MIME filter for the system picker when importing a profile.
//
// This must stay the catch-all wildcard. Measured on MIUI with Android 14,
// opening the picker for the same folder gives:
//
//     application/json          -> "no files"
//     application/octet-stream  -> "no files"
//     text/plain                -> the .json files appear
//     catch-all                 -> the .json files appear
//
// The reason is that this ROM's MediaStore indexes .json as text/plain, so a
// filter of application/json hides every profile the user wants to import.
// Narrowing the filter would silently empty the picker again.
private val IMPORT_MIME_TYPES = arrayOf(
    "*/*",
)''',
    "document why the picker needs a wildcard MIME",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/configuration/NewProfileScreen.kt",
    "            contract = ActivityResultContracts.GetContent(),",
    '''            // GetContent() with no argument sends `*/*`, and MIUI's
            // DocumentsUI renders `*/*` as "no files" inside Download - the
            // picker shows an empty list even though the documents provider can
            // read the files. OpenDocument() takes its MIME list at launch()
            // time and makes the list appear.
            contract = ActivityResultContracts.OpenDocument(),''',
    "switch to OpenDocument, MIME list is supplied at launch()",
)

edit(
    "app/src/main/java/io/nekohasekai/sfa/compose/screen/configuration/NewProfileScreen.kt",
    'onClick = { filePickerLauncher.launch("*/*") },',
    '''// OpenDocument's launch argument is Array<String>, and it must be the
                                    // same wildcard list as the contract input.
                                    onClick = { filePickerLauncher.launch(IMPORT_MIME_TYPES) },''',
    "OpenDocument takes an Array<String>, not a bare MIME string",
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
