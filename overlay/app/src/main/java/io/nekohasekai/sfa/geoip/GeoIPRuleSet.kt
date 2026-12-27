package io.nekohasekai.sfa.geoip

import io.nekohasekai.sfa.Application
import io.nekohasekai.sfa.constant.Path
import io.nekohasekai.sfa.database.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * A rule-set that ships inside the APK and can be refreshed from upstream.
 *
 * Files live in libbox's working directory (`getExternalFilesDir(null)`), so
 * profiles can reference them by bare file name (`geoip-cn.srs`, `gfwlist.srs`).
 * If external storage is unavailable and the store falls back to `filesDir`,
 * [profilePath] returns the full absolute path instead.
 *
 * All filesystem mutations are serialised by [ioMutex] so start-up updates,
 * manual refreshes, and resets never race on temporary files.
 */
class RuleSetStore(
    /** Human-readable name, used by the settings screen. */
    val displayName: String,
    /** File name inside [directory], e.g. `gfwlist.srs`. */
    val fileName: String,
    /** Asset name inside the APK, usually identical to [fileName]. */
    val assetName: String,
    /** Upstream URL used when the caller passes no override. */
    val defaultUrl: String,
    /** Extra mirror URLs tried in order when [defaultUrl] fails. */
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

    /** Serialises extract / download / reset on this rule-set's files. */
    private val ioMutex = Mutex()

    /**
     * Where the rule-set files live.
     * Prefers libbox's working directory (`getExternalFilesDir(null)`).
     */
    val directory: File
        get() = Application.application.getExternalFilesDir(null)
            ?: Application.application.filesDir

    private fun isInWorkingDir(): Boolean =
        Application.application.getExternalFilesDir(null) != null

    val file: File
        get() = File(directory, fileName)

    /**
     * Path written into the profile JSON: bare file name when stored in
     * libbox's working directory, or absolute path when fallen back to
     * internal `filesDir`.
     */
    fun profilePath(): String = if (isInWorkingDir()) fileName else file.absolutePath

    fun exists(): Boolean = file.isFile && file.length() > 0

    fun size(): Long = if (exists()) file.length() else 0L

    val autoUpdateEnabled: Boolean get() = autoUpdate()
    val updateIntervalHours: Int get() = intervalHours()
    val lastUpdateValue: Long get() = lastUpdate()
    val lastVersionValue: String get() = lastVersion()
    val lastErrorValue: String get() = lastError()

    fun setAutoUpdateEnabled(enabled: Boolean) = setAutoUpdate(enabled)
    fun setUpdateIntervalHours(hours: Int) = setIntervalHours(hours)

    /** Legacy location used by older builds: `filesDir/rules/`. */
    private val legacyDirectory: File
        get() = File(Application.application.filesDir, "rules")

    /**
     * Ensures a valid rule-set file exists on disk.
     *
     * - Validates existing files with [looksLikeSrs] so a corrupted file is
     *   healed automatically.
     * - When running on the bundled copy (`lastUpdateValue == 0L`), refreshes
     *   it if the APK asset changed after an app upgrade.
     * - Never overwrites a valid remotely downloaded rule-set (`lastUpdateValue > 0L`).
     */
    suspend fun ensureInstalled(): File = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            ensureInstalledLocked()
        }
    }

    private fun ensureInstalledLocked(): File {
        val target = file
        directory.mkdirs()

        val targetValid = looksLikeSrs(target)
        if (targetValid) {
            if (lastUpdateValue > 0L) {
                return target
            }
            // User is still on the bundled copy; check if an APK upgrade shipped
            // a newer asset.
            if (matchesBundledAsset(target)) {
                return target
            }
        } else if (!target.exists()) {
            // Migrate from legacy filesDir/rules before extracting the asset.
            val legacy = File(legacyDirectory, fileName)
            if (looksLikeSrs(legacy)) {
                runCatching {
                    val tmp = File(directory, "$fileName.migrate")
                    legacy.copyTo(tmp, overwrite = true)
                    if (tmp.renameTo(target)) {
                        legacy.delete()
                        return target
                    }
                    tmp.delete()
                }
            }
        }

        extractAssetLocked(target)
        return target
    }

    private fun extractAssetLocked(target: File) {
        val tmp = File(directory, "$fileName.tmp")
        try {
            Application.application.assets.open(assetName).use { input ->
                tmp.outputStream().use { output -> input.copyTo(output) }
            }
            if (!looksLikeSrs(tmp)) {
                error("bundled $fileName is not a valid srs file")
            }
            if (!tmp.renameTo(target)) {
                error("failed to move $tmp into $target")
            }
            setLastError("")
        } catch (e: Exception) {
            tmp.delete()
            setLastError("extract: ${e.message}")
            throw e
        }
    }

    private fun matchesBundledAsset(target: File): Boolean = runCatching {
        val assetBytes = Application.application.assets.open(assetName).use { it.readBytes() }
        if (target.length() != assetBytes.size.toLong()) return@runCatching false
        val fileHash = sha256(target.readBytes())
        val assetHash = sha256(assetBytes)
        fileHash.contentEquals(assetHash)
    }.getOrDefault(false)

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    /**
     * Restores the bundled APK asset, clearing remote update metadata.
     * Errors are returned in [Result.failure] instead of swallowed.
     */
    suspend fun resetToBundled(): Result<Long> = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            runCatching {
                directory.mkdirs()
                val target = file
                extractAssetLocked(target)
                setLastUpdate(0L)
                setLastVersion("")
                setLastError("")
                target.length()
            }
        }
    }

    /**
     * Updates the rule-set only if [isUpdateDue] is still true once [ioMutex]
     * is acquired (prevents duplicate downloads from rapid service restarts).
     */
    suspend fun updateIfDue(url: String = defaultUrl): Result<Long>? = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            if (!isUpdateDue()) return@withContext null
            updateLocked(url)
        }
    }

    /**
     * Downloads the latest rule-set, trying [defaultUrl] and then every entry
     * of [mirrorUrls]. On failure the existing file is left untouched.
     */
    suspend fun update(url: String = defaultUrl): Result<Long> = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            updateLocked(url)
        }
    }

    private fun updateLocked(url: String): Result<Long> {
        val candidates = (listOf(url) + mirrorUrls).distinct()
        val failures = mutableListOf<String>()

        for (candidate in candidates) {
            val result = runCatching { download(candidate) }
            if (result.isSuccess) {
                setLastUpdate(System.currentTimeMillis())
                // Keep the previously recorded version if the metadata request fails.
                readVersionFromUrl(candidate)?.let { setLastVersion(it) }
                setLastError("")
                return Result.success(result.getOrThrow())
            }
            failures += "$candidate: ${result.exceptionOrNull()?.message}"
        }

        val message = failures.joinToString(" | ")
        setLastError(message)
        return Result.failure(IllegalStateException(message))
    }

    /** One download attempt against a single URL, replaced atomically via rename. */
    private fun download(url: String): Long {
        directory.mkdirs()
        val tmp = File(directory, "$fileName.download")

        try {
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
                error("not a valid srs rule-set")
            }

            val target = file
            if (!tmp.renameTo(target)) {
                error("failed to atomically replace $target")
            }
            return target.length()
        } finally {
            if (tmp.exists()) {
                tmp.delete()
            }
        }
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
            connection.inputStream.bufferedReader().readText().trim().take(64).ifEmpty { null }
        } finally {
            connection.disconnect()
        }
    }.getOrNull()

    private fun looksLikeSrs(f: File): Boolean {
        if (!f.isFile || f.length() < 16) return false
        val head = ByteArray(srsMagic.size)
        return runCatching {
            f.inputStream().use { input ->
                var readTotal = 0
                while (readTotal < head.size) {
                    val n = input.read(head, readTotal, head.size - readTotal)
                    if (n <= 0) return@runCatching false
                    readTotal += n
                }
                head.contentEquals(srsMagic)
            }
        }.getOrDefault(false)
    }

    /** True when auto-update is due according to the stored interval. */
    fun isUpdateDue(): Boolean {
        if (!autoUpdateEnabled) return false
        if (!looksLikeSrs(file)) return true
        val intervalMs = updateIntervalHours * 3_600_000L
        if (intervalMs <= 0L) return false
        val last = lastUpdateValue
        return last <= 0L || System.currentTimeMillis() - last >= intervalMs
    }
}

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
