package org.flowseal.tgwsproxy.proxy

/**
 * Which Cloudflare proxy domain each DC uses (upstream proxy/balancer.py): one domain per DC,
 * picked at random, kept while it works, and the others tried in random order after it.
 */
class Balancer {
    @Volatile var domains: List<String> = emptyList()
        private set
    private val dcToDomain = HashMap<Int, String>()
    private val failedAt = HashMap<Pair<Int, String>, Long>()

    @Synchronized
    fun updateDomainsList(list: List<String>) {
        if (domains.sorted() == list.sorted()) return
        domains = list.toList()
        dcToDomain.clear()
        failedAt.clear()
        if (domains.isEmpty()) return
        for (dc in MtConst.CF_DCS) dcToDomain[dc] = domains.random()
    }

    /** True when the DC switched to [domain]. */
    @Synchronized
    fun updateDomainForDc(dc: Int, domain: String): Boolean {
        if (dcToDomain[dc] == domain) return false
        dcToDomain[dc] = domain
        return true
    }

    /** Remember a failed domain for this DC (96089): without this
     *  the fallback re-burned up to six 8s attempts per client
     *  connection on the same dead domains - hundreds of tries
     *  in the device journal, worsening the throttling. */
    @Synchronized
    fun markFailed(dc: Int, domain: String) {
        failedAt[dc to domain] = System.nanoTime() / 1_000_000
    }

    /** Working domain first, then domains not failed recently
     *  shuffled, recently failed ones last (90s cooldown). */
    @Synchronized
    fun domainsForDc(dc: Int): List<String> {
        val now = System.nanoTime() / 1_000_000
        // Never-failed domains are fresh by definition: defaulting them
        // to timestamp 0 made every domain "stale" while the machine
        // uptime was under the 90s cooldown (fresh CI runners), which
        // shuffled the demoted domain back to the front at random.
        val fresh = domains.filter { val t = failedAt[dc to it]; t == null || now - t > 90_000L }
        val stale = domains.filter { val t = failedAt[dc to it]; t != null && now - t <= 90_000L }
        val current = dcToDomain[dc]
        val out = ArrayList<String>()
        if (current != null && current in fresh) out.add(current)
        for (d in fresh.shuffled()) if (d != current) out.add(d)
        out.addAll(stale.shuffled())
        return out
    }
}
