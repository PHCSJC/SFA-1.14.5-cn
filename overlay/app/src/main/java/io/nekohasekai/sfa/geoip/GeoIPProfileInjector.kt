package io.nekohasekai.sfa.geoip

import org.json.JSONArray
import org.json.JSONObject

/**
 * Rewrites a sing-box profile so its bundled rule-sets resolve to the
 * app-managed local files instead of a remote URL or an inline list.
 *
 * Two rule-sets are handled
 * -------------------------
 * `geoip-cn` - China IPv4 ranges. Referenced *after* the `resolve` action, so
 *              the match is against the resolved address.
 * `gfwlist`  - blocked domains. Referenced *before* the `resolve` action, so
 *              the match is against the request's own hostname and those names
 *              never get resolved locally at all.
 *
 * Why local files at all
 * ----------------------
 * A profile can reference either rule-set in three ways:
 *
 *   1. `type: inline` with thousands of entries baked into the profile JSON.
 *      Works offline but the data goes stale and bloats the file - the
 *      `geoip-cn` inline list alone was 356 KB of a 356 KB profile.
 *   2. `type: remote` pointing at a URL. Fresh, but a failed first download
 *      makes sing-box abort *after* the tun device is already up, which
 *      blackholes every packet until the service is stopped by hand.
 *   3. `type: local` pointing at a file on disk.
 *
 * This class turns (1) and (2) into (3), pointing at the files managed by
 * [GeoIPRuleSet] and [GfwListRuleSet]. That gives us:
 *
 *   - no network dependency at start-up (the files are extracted from the APK),
 *   - no tun blackhole when the network is down,
 *   - a single place to refresh the data (the updater), independent of profiles.
 *
 * Profiles that mention neither tag are returned unchanged apart from the
 * normalisations below.
 */
object GeoIPProfileInjector {

    const val RULE_SET_TAG = "geoip-cn"

    /** Tags a profile may use for the China-IP list. */
    private val GEOIP_ALIASES = setOf("geoip-cn", "geoip_cn", "cn-ip", "cn_ip", "china-ip")

    /** Tags a profile may use for the blocked-domain list. */
    private val GFW_ALIASES = setOf("gfwlist", "gfw-list", "gfw_list", "blocked-domain", "blocked_domain")

    /**
     * Normalises a profile and, when it references a bundled rule-set, points
     * that rule-set at the app-managed local file.
     *
     * Three kinds of work happen here, and they deliberately have different
     * gates. This distinction matters because a profile without either
     * rule-set is still fully affected by the normalisations below.
     *
     * 1. `normalizeSniffRule` / `normalizeTunStack` / `breakResolverLoop` -
     *    normalization always runs.
     *
     *    These fix behaviours that break the profile regardless of what the
     *    user wrote: an unbounded `sniff` stalls every TCP connection in
     *    pre-match, and `stack: system` drops every outbound once the app is
     *    excluded from the VPN. Both were previously gated behind a
     *    "mentions geoip-cn" check, so a profile that simply did not mention it
     *    skipped them entirely and stayed broken.
     *
     * 2. The rule-set rewrite - only when the corresponding list is present.
     *
     *    There is nothing to rewrite otherwise, and returning the original
     *    string keeps a profile that never used either list byte-identical.
     *
     * A profile that fails to parse is returned verbatim: a config the user
     * could previously load must keep loading.
     */
    fun inject(profileJson: String, geoipPath: String, gfwPath: String): String {
        return runCatching {
            val root = JSONObject(profileJson)
            val route = root.optJSONObject("route") ?: return profileJson

            val sniffChanged = normalizeSniffRule(route)
            val stackChanged = normalizeTunStack(root)
            val resolverChanged = breakResolverLoop(root, route)

            val geoipChanged = if (geoipPath.isEmpty()) {
                false
            } else {
                rewriteRuleSets(route, GEOIP_ALIASES, geoipPath)
            }
            val gfwChanged = if (gfwPath.isEmpty()) {
                false
            } else {
                rewriteRuleSets(route, GFW_ALIASES, gfwPath)
            }

            if (!sniffChanged && !stackChanged && !resolverChanged && !geoipChanged && !gfwChanged) {
                return profileJson
            }
            root.put("route", route)
            root.toString()
        }.getOrDefault(profileJson)
    }

    /**
     * Points every rule-set whose tag is in [aliases] at [localPath].
     *
     * [localPath] may be absolute or a bare file name; a bare name is written
     * through unchanged so the profile stays portable. See [relativeName].
     *
     * Returns true when at least one entry was rewritten, so the caller knows
     * whether the serialised profile differs from the input.
     */
    private fun rewriteRuleSets(route: JSONObject, aliases: Set<String>, localPath: String): Boolean {
        val ruleSets = route.optJSONArray("rule_set") ?: return false
        val path = relativeName(localPath)
        var changed = false
        val rewritten = JSONArray()
        for (i in 0 until ruleSets.length()) {
            val entry = ruleSets.optJSONObject(i) ?: continue
            val tag = entry.optString("tag")
            if (tag !in aliases) {
                rewritten.put(entry)
                continue
            }
            rewritten.put(localRuleSet(tag, path))
            changed = true
        }
        if (changed) {
            route.put("rule_set", rewritten)
        }
        return changed
    }

    /**
     * Breaks the resolver / proxy dependency loop.
     *
     * The loop
     * --------
     * When an outbound's `server` is a domain name, sing-box has to resolve it
     * before it can dial. That resolution goes through `dns`, and the transport
     * it uses is chosen by `route.default_domain_resolver`. If that transport
     * itself carries a `detour` pointing back at the outbound we are trying to
     * build, nothing can ever start:
     *
     *     proxy.server = example.com
     *       -> resolve example.com
     *         -> route.default_domain_resolver = "remote"
     *           -> remote = { detour: "proxy" }
     *             -> needs proxy, which needs the resolution we are inside of
     *
     * Observed on device as a ten second timeout repeated forever:
     *
     *     dns: lookup domain cm.azaz.eu.org
     *     dns: lookup failed for cm.azaz.eu.org: dial TCP connection: context deadline exceeded
     *     dns: lookup domain cm.azaz.eu.org
     *
     * The fix
     * -------
     * Point `route.default_domain_resolver` at a server that has no `detour`.
     * That server answers over the physical interface, so it works before any
     * outbound exists. The user's own DNS routing inside `dns.rules` is left
     * untouched: only the resolver used for bootstrapping outbound servers is
     * changed.
     *
     * Nothing is changed when there is no loop, when the resolver already has
     * no detour, or when no detour-free server exists.
     */
    private fun breakResolverLoop(root: JSONObject, route: JSONObject): Boolean {
        val resolverName = route.optString("default_domain_resolver")
        if (resolverName.isEmpty()) return false

        val dns = root.optJSONObject("dns") ?: return false
        val servers = dns.optJSONArray("servers") ?: return false

        fun detourOf(tag: String): String? {
            for (i in 0 until servers.length()) {
                val server = servers.optJSONObject(i) ?: continue
                if (server.optString("tag") != tag) continue
                val detour = server.optString("detour")
                return detour.ifEmpty { null }
            }
            return null
        }

        // The configured resolver is fine when it does not ride an outbound.
        if (detourOf(resolverName) == null) return false

        // Find a server that can answer without any outbound in place.
        var fallback: String? = null
        for (i in 0 until servers.length()) {
            val server = servers.optJSONObject(i) ?: continue
            val tag = server.optString("tag")
            if (tag.isEmpty()) continue
            if (server.optString("detour").isNotEmpty()) continue
            if (server.optString("type") == "fakeip") continue
            fallback = tag
            break
        }
        if (fallback == null) return false

        route.put("default_domain_resolver", fallback)
        return true
    }

    /**
     * Forces the tun inbound onto the gVisor stack.
     *
     * Why `system` is not safe here
     * -----------------------------
     * With `stack: system` the tun device is driven by the kernel's own TCP/IP
     * stack, so a packet that sing-box writes for a `direct` outbound can be
     * routed straight back into the same tun device. When the core is excluded
     * from the VPN (see the note in BoxService) this does not normally happen,
     * but on this device it still does: `route(direct)` is logged, then the
     * connection silently never reaches an outbound, with no error and no
     * close event. Domestic sites then hang until the browser gives up, which
     * is the "either it will not open, or it takes tens of seconds" symptom.
     *
     * The gVisor stack (`stack: gvisor`) keeps its own user-space TCP/IP
     * implementation, so the outbound socket is a normal host socket that
     * cannot be re-captured by the tun device. Measured on the same profile:
     * `system` gives 0 outbound connections for 89 matched rules, `gvisor`
     * gives 22 outbound connections for 22 inbound ones.
     *
     * `system` is treated as unsafe and rewritten, because it is the exact
     * value that produces the stall. Any other explicit stack is left alone.
     */
    private fun normalizeTunStack(root: JSONObject): Boolean {
        val inbounds = root.optJSONArray("inbounds") ?: return false
        var changed = false
        for (i in 0 until inbounds.length()) {
            val inbound = inbounds.optJSONObject(i) ?: continue
            if (inbound.optString("type") != "tun") continue
            val current = inbound.optString("stack")
            if (current.isNotEmpty() && current != "system") continue
            inbound.put("stack", "gvisor")
            inbounds.put(i, inbound)
            changed = true
        }
        if (changed) {
            root.put("inbounds", inbounds)
        }
        return changed
    }

    private fun localRuleSet(tag: String, localPath: String) = JSONObject().apply {
        put("type", "local")
        put("tag", tag)
        put("format", "binary")
        put("path", localPath)
    }

    /**
     * Turns the app-managed absolute paths into the bare file names a profile
     * should carry.
     *
     * Why a bare name works
     * ---------------------
     * sing-box resolves a relative rule-set path as
     * `filemanager.BasePath(ctx, path)`, and libbox installs that manager with
     * `WithDefault(ctx, sWorkingPath, sTempPath, ...)`. SFA sets `workingPath`
     * to `getExternalFilesDir(null)`, so `"path": "gfwlist.srs"` resolves to
     * `<external files dir>/gfwlist.srs` — exactly where [GeoIPRuleSet] and
     * [GfwListRuleSet] keep the files.
     *
     * The benefit is portability: the profile no longer hardcodes
     * `/data/user/0/io.nekohasekai.sfa/...`, so it keeps working across a
     * reinstall that changes the uid, a work-profile clone, or a second device.
     */
    private fun relativeName(absolutePath: String): String =
        absolutePath.substringAfterLast('/')

    /**
     * Restricts `sniff` to DNS so it cannot stall the rule chain.
     *
     * Why the port restriction and not just a timeout
     * -----------------------------------------------
     * `sniff` on a TCP connection runs `sniff.PeekStream`, which sets a read
     * deadline on the inbound connection and waits for the client's first
     * payload. On this device the tun TCP connection does not honour that
     * deadline: the read never returns, so the goroutine blocks forever and the
     * rule chain never advances past `sniff`. Every TCP connection then sits in
     * `pre-match` and never reaches an outbound, which looks like "no internet"
     * while DNS and ICMP keep working. Adding a `timeout` does not help, because
     * the deadline itself is what is ignored.
     *
     * Restricting the rule to port 53 keeps the only sniff result we actually
     * need - the `hijack-dns` match - on the UDP/packet path, which does not use
     * `PeekStream`, and leaves TCP completely untouched.
     *
     * If a profile already carries an explicit `sniff` rule with its own
     * `port`/`port_range`, it is left alone: the author asked for something
     * specific.
     */
    private fun normalizeSniffRule(route: JSONObject): Boolean {
        val rules = route.optJSONArray("rules") ?: return false
        var changed = false
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: continue
            if (rule.optString("action") != "sniff") continue
            if (rule.has("port") || rule.has("port_range")) continue
            rule.put("port", 53)
            if (!rule.has("timeout")) rule.put("timeout", "300ms")
            rules.put(i, rule)
            changed = true
        }
        if (changed) {
            route.put("rules", rules)
        }
        return changed
    }

    /** True when the profile already points a bundled rule-set at its local file. */
    fun alreadyLocal(profileJson: String, localPath: String): Boolean =
        profileJson.contains("\"type\":\"local\"") &&
            profileJson.contains("\"${relativeName(localPath)}\"")
}
