package org.flowseal.tgwsproxy.proxy

import java.util.concurrent.atomic.AtomicLong

/** Connection and traffic counters (upstream proxy/stats.py). */
class Stats {
    val directAttempts = AtomicLong()
    val directSuccess = AtomicLong()
    val directFail = AtomicLong()
    val directProtectFail = AtomicLong()
    val wsFailSocksTcp = AtomicLong()
    val wsFailTls = AtomicLong()
    val wsFailUpgrade = AtomicLong()
    val wsFailTimeout = AtomicLong()
    val wsHttp = AtomicLong()
    val poolWaitServed = AtomicLong()
    val poolWaitExpired = AtomicLong()
    val wsPrimaryConnected = AtomicLong()
    val wsBackupConnected = AtomicLong()
    // Fixed buckets only: 1..5, 203 and other; never store addresses or identity.
    private val dcRequests = Array(7) { AtomicLong() }
    private val dcWs = Array(7) { AtomicLong() }
    private fun bucket(dc: Int): Int = when (dc) { in 1..5 -> dc-1; 203 -> 5; else -> 6 }
    fun countDc(dc: Int) { dcRequests[bucket(dc)].incrementAndGet() }
    fun countDcWs(dc: Int) { dcWs[bucket(dc)].incrementAndGet() }
    fun dcSummary(): String = listOf("1","2","3","4","5","203","другие").mapIndexed { i, name ->
        "DC$name: подключений ${dcRequests[i].get()}, WS ${dcWs[i].get()}"
    }.joinToString("; ")
    val plain80DirectAttempts = AtomicLong()
    val plain80DirectSuccess = AtomicLong()
    val plain80SocksAttempts = AtomicLong()
    val plain80SocksSuccess = AtomicLong()
    val plain80Failures = AtomicLong()
    val plain80Skipped = AtomicLong()
    val plain203Attempts = AtomicLong()
    val plain203Connected = AtomicLong()
    val plain203Errors = AtomicLong()
    val connectionsTotal = AtomicLong()
    val connectionsActive = AtomicLong()
    val connectionsWs = AtomicLong()
    val connectionsH2 = AtomicLong()
    val h2TcpConnections = AtomicLong()
    val h2Requests = AtomicLong()
    val h2Errors = AtomicLong()
    val connectionsTcpFallback = AtomicLong()
    val connectionsCfproxy = AtomicLong()
    val connectionsFronting = AtomicLong()
    val connectionsBad = AtomicLong()
    val connectionsMasked = AtomicLong()
    val wsErrors = AtomicLong()
    val bytesUp = AtomicLong()
    val bytesDown = AtomicLong()
    val poolHits = AtomicLong()
    val poolMisses = AtomicLong()
    val cfPoolHits = AtomicLong()
    val cfPoolMisses = AtomicLong()

    fun summary(): String {
        val pool = poolHits.get() + poolMisses.get()
        val cfPool = cfPoolHits.get() + cfPoolMisses.get()
        return "total=${connectionsTotal.get()} active=${connectionsActive.get()} " +
            "ws=${connectionsWs.get()} h2=${connectionsH2.get()} h2_tcp=${h2TcpConnections.get()} " +
            "h2_req=${h2Requests.get()} h2_err=${h2Errors.get()} " +
            "tcp_fb=${connectionsTcpFallback.get()} cf=${connectionsCfproxy.get()} " +
            "front=${connectionsFronting.get()} bad=${connectionsBad.get()} " +
            "masked=${connectionsMasked.get()} err=${wsErrors.get()} " +
            "pool=${if (pool > 0) "${poolHits.get()}/$pool" else "n/a"} " +
            "cf_pool=${if (cfPool > 0) "${cfPoolHits.get()}/$cfPool" else "n/a"} " +
            "up=${humanBytes(bytesUp.get())} down=${humanBytes(bytesDown.get())}"
    }
}
