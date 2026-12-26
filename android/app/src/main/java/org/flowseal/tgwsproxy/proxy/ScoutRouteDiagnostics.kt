package org.flowseal.tgwsproxy.proxy

import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.io.DataInputStream
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.Callable
import java.util.function.Predicate

/** Manual-only narrow diagnostic: six fixed Telegram addresses; no session, token or message. */
object ScoutRouteDiagnostics {
    private const val TIMEOUT = 3500
    private fun error(e: Throwable): String = when (e) {
        is SocketTimeoutException -> "тайм-аут"
        is WsHandshakeError -> "HTTP ${e.statusCode}"
        is javax.net.ssl.SSLException -> "TLS ${e.javaClass.simpleName}"
        is java.io.EOFException -> "соединение закрыто"
        else -> e.javaClass.simpleName
    }
    private fun direct(ip: String, protector: Predicate<Socket>): String {
        var where = "создание сокета"
        val s = Socket()
        try {
            s.bind(InetSocketAddress(0))
            where = "защита сокета"
            if (!protector.test(s)) return "защита отклонена (до TCP)"
            where = "TCP"
            val ws = RawWebSocket.connect(ip, "kws2.web.telegram.org", timeoutMs=TIMEOUT, protectedDirect=s,
                failureObserver = { phase, _ -> where = when(phase) { "socks_tcp" -> "TCP"; "tls" -> "TLS"; else -> "WebSocket" } })
            ws.close()
            return "TCP + TLS + WS успешны (101)"
        } catch (e: Exception) {
            s.closeQuietly(); return "$where: ${error(e)}"
        }
    }
    /** Explicit SOCKS5 response, so e.g. reply 4 is not confused with a local port refusal. */
    private fun socksStatus(ip: String): String {
        var stage = "локальный порт 19993"
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1",19993),TIMEOUT);s.soTimeout=TIMEOUT
                val input=DataInputStream(s.getInputStream()); val out=s.getOutputStream()
                stage="SOCKS приветствие";out.write(byteArrayOf(5,1,0));out.flush()
                if(input.readUnsignedByte()!=5 || input.readUnsignedByte()!=0) return "$stage: отказ"
                val bytes=ip.split('.').map { it.toInt().toByte() }.toByteArray()
                stage="SOCKS CONNECT";out.write(byteArrayOf(5,1,0,1)+bytes+byteArrayOf(1,0xbb.toByte()));out.flush()
                val ver=input.readUnsignedByte();val code=input.readUnsignedByte();val reserved=input.readUnsignedByte();val type=input.readUnsignedByte()
                if(ver!=5 || reserved!=0) return "$stage: неверный ответ"
                val len=when(type){1->4;4->16;3->input.readUnsignedByte();else->return "$stage: неверный адрес"}
                val discard=ByteArray(len+2);input.readFully(discard)
                return if(code==0) "ok" else "$stage: код $code"
            }
        } catch(e: Exception) { return "$stage: ${error(e)}" }
    }
    private fun viaSocks(ip: String): String {
        val status=socksStatus(ip)
        if(status!="ok") return status
        var stage="SOCKS/TCP повтор"
        return try {
            val ws=RawWebSocket.connect(ip,"kws2.web.telegram.org",timeoutMs=TIMEOUT,
                failureObserver={phase,_-> stage=when(phase){"socks_tcp"->"SOCKS/TCP повтор";"tls"->"TLS";else->"WebSocket"}})
            ws.close();"SOCKS + TCP + TLS + WS успешны (101)"
        } catch(e: Exception){"$stage: ${error(e)}"}
    }
    private fun oldRun(protector: Predicate<Socket>?): String {
        if(protector==null)return "Диагностика недоступна: нет защиты сокета."
        val exec=Executors.newFixedThreadPool(12) { r -> Thread(r,"tg-route-diagnostic").apply {isDaemon=true} }
        val ips = listOf("149.154.166.110", "149.154.170.96", "149.154.170.200", "149.154.170.100", "149.154.167.220", "149.154.167.99")
        val items = ips.flatMap { ip -> listOf(
            "DC2 $ip напрямую" to Callable { direct(ip, protector) },
            "DC2 $ip через ByeDPI" to Callable { viaSocks(ip) }
        ) }

        val start=System.nanoTime();val deadline=start+TimeUnit.SECONDS.toNanos(14)
        val futures=items.map { exec.submit(it.second) }
        return try {
            val results = items.mapIndexed { i, entry ->
                val remaining=deadline-System.nanoTime()
                val value=try {if(remaining<=0) "превышен общий срок" else futures[i].get(remaining,TimeUnit.NANOSECONDS)} catch(_:Exception){"превышен общий срок или ошибка теста"}
                (if (i % 2 == 0) "напрямую" else "через ByeDPI") to value
            }
            "DC2 IPv4 ×${ips.size}: " + results.groupBy { it.first }.entries.joinToString("; ") { (kind, group) ->
                kind + ": " + group.groupingBy { it.second }.eachCount().entries.joinToString(", ") { (value, count) -> "$value ×$count" }
            }
        } finally {futures.forEach { if(!it.isDone) it.cancel(true) };exec.shutdownNow()}
    }
    private fun elapsed(t: Long) = TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-t)
    private fun interfaces(): String = try {
        val all = java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())
        var up = 0; var v4 = 0; var v6 = 0
        for (n in all) if (n.isUp && !n.isLoopback) { up++; for (a in java.util.Collections.list(n.inetAddresses)) {
            if (a is java.net.Inet4Address && !a.isLoopbackAddress && !a.isLinkLocalAddress) v4++
            if (a is java.net.Inet6Address && !a.isLoopbackAddress && !a.isLinkLocalAddress && !a.isSiteLocalAddress && !a.isMulticastAddress) v6++
        } }
        "Интерфейсы: активных $up, IPv4 адресов $v4, нелокальных IPv6 адресов $v6; VPN-интерфейс тоже может учитываться; адреса не выводятся. Это не проверка маршрута."
    } catch (e: Exception) { "Интерфейсы: данные недоступны (${e.javaClass.simpleName})" }
    private fun route(label: String, ip: String, host: String, plain: Boolean, direct: Boolean, protector: Predicate<Socket>): String {
        val start=System.nanoTime();var phase=if(direct) "создание и защита" else "SOCKS/TCP";var raw: Socket?=null
        try {
            if(direct){raw=Socket();raw.bind(InetSocketAddress(0));if(!protector.test(raw))return "$label: защита сокета отклонена, ${elapsed(start)} мс"}
            val ws=RawWebSocket.connect(ip,host,timeoutMs=5000,secure=!plain,protectedDirect=raw,
                failureObserver={p,_->phase=when(p){"socks_tcp"->if(direct) "TCP" else "SOCKS/TCP"; "tls"->"TLS";else->"HTTP/WS"}})
            ws.close();return "$label: TCP + ${if(plain) "HTTP/WS 101 (без TLS)" else "TLS + WS 101"}, ${elapsed(start)} мс"
        } catch(e:Exception) { try{raw?.close()}catch(_:Exception){};return "$label: $phase — ${error(e)}, ${elapsed(start)} мс" }
    }
    private fun control(label:String, ip:String, protector:Predicate<Socket>):String {
        val t=System.nanoTime();var phase="защита";val s=Socket()
        return try { s.bind(InetSocketAddress(0));if(!protector.test(s)) return "$label: защита отклонена";phase="TCP";s.connect(InetSocketAddress(ip,443),5000);"$label: TCP подключён за ${elapsed(t)} мс (не TLS)" }
        catch(e:Exception){"$label: $phase — ${error(e)}, ${elapsed(t)} мс"} finally {try{s.close()}catch(_:Exception){}}
    }
    fun run(protector: Predicate<Socket>?): String {
        if(protector==null) return "Нет защиты сокета; проверка не запущена."
        val jobs = listOf<Pair<String,Callable<String>>>(
            "IPv4 DC2 (6 адресов)" to Callable { oldRun(protector) },
            "Контроль IPv4" to Callable { control("Контроль IPv4 1.1.1.1:443 напрямую", "1.1.1.1",protector) },
            "Контроль IPv6" to Callable { control("Контроль IPv6 Cloudflare:443 напрямую", "2606:4700:4700::1111",protector) },
            "DC2 v6 прямой" to Callable { route("DC2 IPv6 WSS напрямую", "2001:67c:4e8:f004::9","kws2.web.telegram.org",false,true,protector) },
            "DC2 v6 SOCKS" to Callable { route("DC2 IPv6 WSS через ByeDPI", "2001:67c:4e8:f004::9","kws2.web.telegram.org",false,false,protector) },
            "DC4 v6 прямой" to Callable { route("DC4 IPv6 WSS напрямую", "2001:67c:4e8:f004::9","kws4.web.telegram.org",false,true,protector) },
            "DC4 v6 SOCKS" to Callable { route("DC4 IPv6 WSS через ByeDPI", "2001:67c:4e8:f004::9","kws4.web.telegram.org",false,false,protector) },
            "DC2 WS80 прямой" to Callable { route("DC2 IPv4 WS80 напрямую", "149.154.167.51","149.154.167.51",true,true,protector) },
            "DC2 WS80 SOCKS" to Callable { route("DC2 IPv4 WS80 через ByeDPI", "149.154.167.51","149.154.167.51",true,false,protector) },
            "DC4 WS80 прямой" to Callable { route("DC4 IPv4 WS80 напрямую", "149.154.167.91","149.154.167.91",true,true,protector) },
            "DC4 WS80 SOCKS" to Callable { route("DC4 IPv4 WS80 через ByeDPI", "149.154.167.91","149.154.167.91",true,false,protector) }
        )
        val executor=Executors.newFixedThreadPool(jobs.size) { r -> Thread(r,"tg-detailed-probe").apply{isDaemon=true} }
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(17);val fs=jobs.map{executor.submit(it.second)}
        val out=try {jobs.mapIndexed{i,j-> val left=deadline-System.nanoTime();try{if(left<=0) "${j.first}: общий срок истёк" else fs[i].get(left,TimeUnit.NANOSECONDS)}catch(e:Exception){"${j.first}: общий срок истёк или ошибка (${e.javaClass.simpleName})"}}.joinToString("\n")}
        finally{fs.forEach{if(!it.isDone)it.cancel(true)};executor.shutdownNow()}
        return interfaces()+"\nКонтроль — только TCP до стороннего сервиса Cloudflare; данные аккаунта не передаются.\n"+out+"\nWS 101 не подтверждает MTProto или медиа; SOCKS/TCP может означать разные стадии."
    }
}
