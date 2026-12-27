package io.nekohasekai.sfa.geoip

import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress

/**
 * Rewrites a sing-box profile so its bundled rule-sets resolve to the
 * app-managed local files instead of a remote URL or an inline list.
 *
 * Two rule-sets are handled:
 *   - `geoip-cn`: China IPv4 ranges (matched after `resolve`).
 *   - `gfwlist` : blocked domains (matched before `resolve`).
 *
 * Normalisations performed on every profile (even without either rule-set):
 *   1. `normalizeSniffRule` — restricts bare `sniff` rules to port 53 so
 *      tun TCP connections cannot stall in `PeekStream`, while leaving
 *      explicit non-DNS sniffer rules untouched.
 *   2. `breakResolverLoop` — breaks `default_domain_resolver` dependency loops
 *      (both string and object forms), ignoring `detour: "direct"`.
 *
 * Note on tun `stack`:
 *   The custom build no longer excludes the app itself from the VPN, so
 *   `system` and `mixed` both work normally. Explicit or omitted `stack`
 *   values are therefore left untouched (omitting `stack` selects sing-box's
 *   default `mixed`).
 */
object GeoIPProfileInjector {

    const val RULE_SET_TAG = "geoip-cn"

    /** Tags a profile may use for the China-IP list. */
    private val GEOIP_ALIASES = setOf("geoip-cn", "geoip_cn", "cn-ip", "cn_ip", "china-ip")

    /** Tags a profile may use for the blocked-domain list. */
    private val GFW_ALIASES = setOf("gfwlist", "gfw-list", "gfw_list", "blocked-domain", "blocked_domain")

    /** Non-DNS sniffers that should not be forced onto port 53. */
    private val NON_DNS_SNIFFERS = setOf("http", "tls", "quic", "bittorrent", "dtls", "ssh", "rdp", "ntp")

    fun inject(profileJson: String, geoipPath: String, gfwPath: String): String {
        return runCatching {
            val root = JSONObject(profileJson)
            val route = root.optJSONObject("route") ?: return profileJson

            val sniffChanged = normalizeSniffRule(route)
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

            if (!sniffChanged && !resolverChanged && !geoipChanged && !gfwChanged) {
                return profileJson
            }
            root.put("route", route)
            root.toString()
        }.getOrDefault(profileJson)
    }

    /**
     * Points every rule-set whose tag is in [aliases] at [localPath].
     *
     * [localPath] is written verbatim: callers pass a bare file name when the
     * file lives in libbox's working directory (`getExternalFilesDir(null)`),
     * or an absolute path if the store had to fall back to `filesDir`.
     */
    private fun rewriteRuleSets(route: JSONObject, aliases: Set<String>, localPath: String): Boolean {
        val ruleSets = route.optJSONArray("rule_set") ?: return false
        var changed = false
        val rewritten = JSONArray()
        for (i in 0 until ruleSets.length()) {
            val raw = ruleSets.opt(i)
            val entry = raw as? JSONObject
            if (entry == null) {
                rewritten.put(raw)
                continue
            }
            val tag = entry.optString("tag")
            if (tag !in aliases) {
                rewritten.put(entry)
                continue
            }
            rewritten.put(localRuleSet(tag, localPath))
            changed = true
        }
        if (changed) {
            route.put("rule_set", rewritten)
        }
        return changed
    }

    /**
     * Breaks the resolver / proxy dependency loop on `route.default_domain_resolver`.
     *
     * Supports both sing-box string form (`"remote"`) and object form
     * (`{"server": "remote"}`). A server with no `detour` or `detour: "direct"`
     * does not depend on a proxy outbound and is considered safe.
     */
    private fun breakResolverLoop(root: JSONObject, route: JSONObject): Boolean {
        val rawResolver = route.opt("default_domain_resolver") ?: return false
        val resolverObj = rawResolver as? JSONObject
        val resolverName = when (rawResolver) {
            is String -> rawResolver
            is JSONObject -> rawResolver.optString("server")
            else -> return false
        }
        if (resolverName.isEmpty()) return false

        val dns = root.optJSONObject("dns") ?: return false
        val servers = dns.optJSONArray("servers") ?: return false

        fun findServer(tag: String): JSONObject? {
            for (i in 0 until servers.length()) {
                val server = servers.optJSONObject(i) ?: continue
                if (server.optString("tag") == tag) return server
            }
            return null
        }

        fun needsProxyDetour(server: JSONObject?): Boolean {
            if (server == null) return false
            val detour = server.optString("detour")
            return detour.isNotEmpty() && detour != "direct"
        }

        if (!needsProxyDetour(findServer(resolverName))) return false

        // Prefer a detour-free server whose address is an IP literal so it
        // never triggers recursive DNS resolution itself.
        var fallbackIp: String? = null
        var fallbackAny: String? = null
        for (i in 0 until servers.length()) {
            val server = servers.optJSONObject(i) ?: continue
            val tag = server.optString("tag")
            if (tag.isEmpty()) continue
            if (needsProxyDetour(server)) continue
            if (server.optString("type") == "fakeip") continue
            val addr = server.optString("server")
            if (fallbackAny == null) {
                fallbackAny = tag
            }
            if (addr.isNotEmpty() && isIpLiteral(addr)) {
                fallbackIp = tag
                break
            }
        }
        val fallback = fallbackIp ?: fallbackAny ?: return false

        if (resolverObj != null) {
            resolverObj.put("server", fallback)
            route.put("default_domain_resolver", resolverObj)
        } else {
            route.put("default_domain_resolver", fallback)
        }
        return true
    }

    private fun isIpLiteral(host: String): Boolean {
        val cleaned = host.removePrefix("[").removeSuffix("]")
        return runCatching {
            val addr = InetAddress.getByName(cleaned)
            // Guard against InetAddress.getByName resolving a domain name:
            // numeric literals always match their own form or IPv4/IPv6 syntax.
            cleaned.matches(Regex("""^[0-9.]+$""")) || cleaned.contains(':') && addr != null
        }.getOrDefault(false)
    }

    private fun localRuleSet(tag: String, localPath: String) = JSONObject().apply {
        put("type", "local")
        put("tag", tag)
        put("format", "binary")
        put("path", localPath)
    }

    /**
     * Restricts bare `sniff` rules to DNS (port 53) so tun TCP cannot stall in
     * `PeekStream`. Rules that already specify `port` / `port_range`, or that
     * explicitly list non-DNS sniffers (`http`, `tls`, `quic`, ...), are left
     * untouched.
     */
    private fun normalizeSniffRule(route: JSONObject): Boolean {
        val rules = route.optJSONArray("rules") ?: return false
        var changed = false
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: continue
            if (rule.optString("action") != "sniff") continue
            if (rule.has("port") || rule.has("port_range")) continue
            if (hasNonDnsSniffer(rule)) continue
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

    private fun hasNonDnsSniffer(rule: JSONObject): Boolean {
        val sniffer = rule.opt("sniffer") ?: return false
        return when (sniffer) {
            is String -> sniffer.lowercase() in NON_DNS_SNIFFERS
            is JSONArray -> {
                for (i in 0 until sniffer.length()) {
                    if (sniffer.optString(i).lowercase() in NON_DNS_SNIFFERS) return true
                }
                false
            }
            else -> false
        }
    }

    /** True when the profile already points a rule-set at [localPath] as `type: local`. */
    fun alreadyLocal(profileJson: String, localPath: String): Boolean {
        return runCatching {
            val root = JSONObject(profileJson)
            val ruleSets = root.optJSONObject("route")?.optJSONArray("rule_set") ?: return false
            val targetName = localPath.substringAfterLast('/')
            for (i in 0 until ruleSets.length()) {
                val entry = ruleSets.optJSONObject(i) ?: continue
                if (entry.optString("type") != "local") continue
                val p = entry.optString("path")
                if (p == localPath || p == targetName) return true
            }
            false
        }.getOrDefault(false)
    }
}
