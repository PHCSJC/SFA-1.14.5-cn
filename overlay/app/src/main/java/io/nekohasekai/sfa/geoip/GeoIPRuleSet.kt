package io.nekohasekai.sfa.geoip

import io.nekohasekai.sfa.Application
import io.nekohasekai.sfa.constant.Path
import io.nekohasekai.sfa.database.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * A rule-set that ships inside the APK and can be refreshed from upstream.
 *
 * Two instances exist, created at the bottom of this file:
 *
 *   [GeoIPRuleSet]   `geoip-cn.srs` - China IPv4 ranges, built by
 *                    PHCSJC/sing-geoip-cn from five public sources.
 *   [GfwListRuleSet] `gfwlist.srs`  - blocked domains, built by
 *                    PHCSJC/sing-gfwlist from gfwlist's AutoProxy rules.
 *
 * They are the same kind of object from the app's point of view, so all the
 * extract / download / validate / schedule logic lives here once. Only the
 * file name, asset name, upstream URL and the settings rows differ, and those
 * are supplied per instance.
 *
 * Design notes that apply to both
 * -------------------------------
 *  - The bundled asset is the *fallback*. A failed download never deletes the
 *    existing file, so the previously working rule-set stays in place.
 *  - Extraction and download both write to a temporary file and rename it into
 *    position, so a crash mid-write cannot leave a truncated .srs behind.
 *  - A .srs file is only accepted when it starts with the sing-box SRS magic
 *    bytes; an HTML error page or a redirect body is rejected.
 *  - The file lives in the app's private `files/rules` directory, so a profile
 *    can reference it as `{"type":"local","path":".../rules/<name>.srs"}`.
 */
class RuleSetStore(
    /** Human-readable name, used by the settings screen. */
    val displayName: String,
    /** File name inside `files/rules`, e.g. `gfwlist.srs`. */
    val fileName: String,
    /** Asset name inside the APK, usually identical to [fileName]. */
    val assetName: String,
    /** Upstream URL used when the caller passes no override. */
    val defaultUrl: String,
    /**
     * Extra URLs tried, in order, when [defaultUrl] fails.
     *
     * Why this is needed: the app excludes itself from its own VPN (see the
     * note in BoxService), so the updater's sockets go out over the physical
     * interface. `raw.githubusercontent.com` is not reachable that way from
     * mainland China, so every update failed with `timeout` even though the
     * proxy itself was working. The mirrors below serve the same bytes over
     * hosts that do resolve.
     */
    val mirrorUrls: List<String>,
    private val autoUpdate: () -> Boolean,
    private val intervalHours: () -> Int,
    private val lastUpdate: () -> Long,
    private val lastVersion: () -> String,
    private val lastError: () -> String,
    private val setAutoUpdate: (Boolean) -> Unit,
    private val setIntervalHours: (Int) -> Unit,
    private val setLastUpdate: (Long) -> Unit,
    private val setLastVersion: (String) -> Unit,
    private val setLastError: (String) -> Unit,
) {

    /** sing-box binary rule-set magic: "SRS". */
    private val srsMagic = byteArrayOf(0x53, 0x52, 0x53)

    /**
     * Where the rule-set files live.
     *
     * This must be libbox's *working directory*, not the app's internal
     * `filesDir`, because a profile now references the rule-sets by bare file
     * name (`"path": "gfwlist.srs"`) and sing-box resolves a relative path as
     * `filemanager.BasePath(ctx, path)`, whose base is `sWorkingPath` —
     * which SFA sets to `getExternalFilesDir(null)` in `Application`.
     *
     * Measured: the app already writes `cache.db`, `CrashReport-Application.log`
     * and `PlatformMetadata-Application.json` into that same directory, so it is
     * writable and reachable by the core without any extra permission.
     */
    val directory: File
        get() = Application.application.getExternalFilesDir(null)
            ?: Application.application.filesDir

    val file: File
        get() = File(directory, fileName)

    fun exists(): Boolean = file.isFile && file.length() > 0

    fun size(): Long = if (exists()) file.length() else 0L

    val autoUpdateEnabled: Boolean get() = autoUpdate()
    val updateIntervalHours: Int get() = intervalHours()
    val lastUpdateValue: Long get() = lastUpdate()
    val lastVersionValue: String get() = lastVersion()
    val lastErrorValue: String get() = lastError()

    fun setAutoUpdateEnabled(enabled: Boolean) = setAutoUpdate(enabled)
    fun setUpdateIntervalHours(hours: Int) = setIntervalHours(hours)

    /**
     * Where older builds kept the rule-sets: `filesDir/rules/`.
     *
     * That location cannot be used any more, because a relative `path` in a
     * profile resolves against libbox's working directory, not `filesDir`. The
     * file is migrated on first run so an already-updated rule-set is not
     * replaced by the older copy bundled in the APK.
     */
    private val legacyDirectory: File
        get() = File(Application.application.filesDir, "rules")

    /**
     * Extracts the bundled asset when no usable rule-set is present yet.
     * Safe to call on every service start: it is a no-op once the file exists.
     */
    suspend fun ensureInstalled(): File = withContext(Dispatchers.IO) {
        val target = file
        if (target.isFile && target.length() > 0) return@withContext target

        directory.mkdirs()

        // Migrate from filesDir/rules before falling back to the bundled asset,
        // so a rule-set the user already refreshed is not silently downgraded.
        val legacy = File(legacyDirectory, fileName)
        if (legacy.isFile && legacy.length() > 0 && looksLikeSrs(legacy)) {
            runCatching {
                legacy.copyTo(target, overwrite = true)
                legacy.delete()
            }
        }
        if (target.isFile && target.length() > 0 && looksLikeSrs(target)) {
            return@withContext target
        }

        val tmp = File(directory, "$fileName.tmp")
        try {
            Application.application.assets.open(assetName).use { input ->
                tmp.outputStream().use { output -> input.copyTo(output) }
            }
            if (!looksLikeSrs(tmp)) {
                error("bundled $fileName is not a valid srs file")
            }
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            setLastError("")
        } catch (e: Exception) {
            tmp.delete()
            setLastError("extract: ${e.message}")
            throw e
        }
        target
    }

    /**
     * Downloads the latest rule-set, trying [defaultUrl] and then every entry
     * of [mirrorUrls].
     *
     * On any failure the existing file is left untouched and the error is
     * recorded, so callers keep running on the previous data. The returned
     * error names every URL that was tried, because "timeout" alone does not
     * tell the user whether the mirror list is also broken.
     */
    suspend fun update(url: String = defaultUrl): Result<Long> = withContext(Dispatchers.IO) {
        val candidates = (listOf(url) + mirrorUrls).distinct()
        val failures = mutableListOf<String>()

        for (candidate in candidates) {
            val result = runCatching { download(candidate) }
            if (result.isSuccess) {
                setLastUpdate(System.currentTimeMillis())
                setLastVersion(readVersionFromUrl(candidate) ?: "")
                setLastError("")
                return@withContext Result.success(result.getOrThrow())
            }
            failures += "$candidate: ${result.exceptionOrNull()?.message}"
        }

        val message = failures.joinToString(" | ")
        setLastError(message)
        Result.failure(IllegalStateException(message))
    }

    /** One download attempt against a single URL. */
    private fun download(url: String): Long {
        directory.mkdirs()
        val tmp = File(directory, "$fileName.download")

        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 45_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SFA-ruleset-updater")
            setRequestProperty("Accept", "application/octet-stream")
        }

        try {
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                error("HTTP $code")
            }
            connection.inputStream.use { input ->
                tmp.outputStream().use { output -> input.copyTo(output) }
            }
        } finally {
            connection.disconnect()
        }

        if (!looksLikeSrs(tmp)) {
            tmp.delete()
            error("not a valid srs rule-set")
        }

        val target = file
        if (!tmp.renameTo(target)) {
            tmp.copyTo(target, overwrite = true)
            tmp.delete()
        }
        return target.length()
    }

    /** Reads the sibling `version` file; purely informational, never fatal. */
    private fun readVersionFromUrl(url: String): String? = runCatching {
        val versionUrl = url.substringBeforeLast('/') + "/version"
        val connection = (URL(versionUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 15_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SFA-ruleset-updater")
        }
        try {
            if (connection.responseCode != HttpURLConnection.HTTP_OK) return@runCatching null
            connection.inputStream.bufferedReader().readText().trim().take(64)
        } finally {
            connection.disconnect()
        }
    }.getOrNull()

    private fun looksLikeSrs(f: File): Boolean {
        if (!f.isFile || f.length() < 16) return false
        val head = ByteArray(srsMagic.size)
        f.inputStream().use { it.read(head) }
        return head.contentEquals(srsMagic)
    }

    /** True when auto-update is due according to the stored interval. */
    fun isUpdateDue(): Boolean {
        if (!autoUpdateEnabled) return false
        if (!exists()) return true
        val intervalMs = updateIntervalHours * 3_600_000L
        if (intervalMs <= 0L) return false
        val last = lastUpdateValue
        return last <= 0L || System.currentTimeMillis() - last >= intervalMs
    }
}

/**
 * China IPv4 rule-set, referenced from profiles as `geoip-cn`.
 * Upstream: https://github.com/PHCSJC/sing-geoip-cn
 */
val GeoIPRuleSet = RuleSetStore(
    displayName = "China IP",
    fileName = Path.GEOIP_RULESET_FILE,
    assetName = Path.GEOIP_RULESET_ASSET,
    defaultUrl = "https://raw.githubusercontent.com/PHCSJC/sing-geoip-cn/main/dist/geoip-cn.srs",
    mirrorUrls = listOf(
        "https://cdn.jsdelivr.net/gh/PHCSJC/sing-geoip-cn@main/dist/geoip-cn.srs",
        "https://gcore.jsdelivr.net/gh/PHCSJC/sing-geoip-cn@main/dist/geoip-cn.srs",
    ),
    autoUpdate = { Settings.geoipAutoUpdateEnabled },
    intervalHours = { Settings.geoipUpdateIntervalHours },
    lastUpdate = { Settings.geoipLastUpdate },
    lastVersion = { Settings.geoipLastVersion },
    lastError = { Settings.geoipLastError },
    setAutoUpdate = { Settings.geoipAutoUpdateEnabled = it },
    setIntervalHours = { Settings.geoipUpdateIntervalHours = it },
    setLastUpdate = { Settings.geoipLastUpdate = it },
    setLastVersion = { Settings.geoipLastVersion = it },
    setLastError = { Settings.geoipLastError = it },
)

/**
 * Blocked-domain rule-set, referenced from profiles as `gfwlist`.
 * Upstream: https://github.com/PHCSJC/sing-gfwlist
 *
 * This one is a *domain* rule-set, not an IP one: a profile puts it in a rule
 * that sends the match straight to the proxy, before the `resolve` action, so
 * those names never need to be resolved through the local DNS at all.
 */
val GfwListRuleSet = RuleSetStore(
    displayName = "Blocked domains",
    fileName = Path.GFW_RULESET_FILE,
    assetName = Path.GFW_RULESET_ASSET,
    defaultUrl = "https://raw.githubusercontent.com/PHCSJC/sing-gfwlist/main/dist/gfwlist.srs",
    mirrorUrls = listOf(
        "https://cdn.jsdelivr.net/gh/PHCSJC/sing-gfwlist@main/dist/gfwlist.srs",
        "https://gcore.jsdelivr.net/gh/PHCSJC/sing-gfwlist@main/dist/gfwlist.srs",
    ),
    autoUpdate = { Settings.gfwAutoUpdateEnabled },
    intervalHours = { Settings.gfwUpdateIntervalHours },
    lastUpdate = { Settings.gfwLastUpdate },
    lastVersion = { Settings.gfwLastVersion },
    lastError = { Settings.gfwLastError },
    setAutoUpdate = { Settings.gfwAutoUpdateEnabled = it },
    setIntervalHours = { Settings.gfwUpdateIntervalHours = it },
    setLastUpdate = { Settings.gfwLastUpdate = it },
    setLastVersion = { Settings.gfwLastVersion = it },
    setLastError = { Settings.gfwLastError = it },
)
