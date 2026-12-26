package org.flowseal.tgwsproxy.proxy

/** Scout's integration: loopback listener; upstream via direct WS / plain 80 and the Cloudflare-proxy fallback (the built-in kws<dc> domains), because direct TCP to the DC IPs is SYN-blackholed by the carrier. */
class ScoutBridge(secret: String, protector: java.util.function.Predicate<java.net.Socket>) {
    private val settings = ProxySettings(host="127.0.0.1", port=1443, secretHex=secret,
        allowScoutPlain203=true, poolSize=0, dcRedirects=mapOf(1 to "149.154.174.100", 2 to "149.154.167.220", 3 to "149.154.174.100", 4 to "149.154.167.220", 5 to "149.154.170.100"), fallbackCfproxy=true, cfproxyUserDomains=emptyList(),
        cfproxyWorkerDomains=emptyList(), cfproxyH2Media=false, disableSecure=false,
        fakeTlsDomain="")
    private val server = ProxyServer(settings)
    init { server.ctx.directSocketProtector = protector }
    fun start() { ProxyLog.sink = { _, _ -> }; server.start() }
    fun stop() { server.stop() }
    fun link(): String = settings.proxyLink()
    /** Counters only: no secret, account, address, payload or message content. */
    fun diagnose(): String {
        val st = server.stats
        val beforeTotal = st.connectionsTotal.get()
        val beforeBad = st.connectionsBad.get()
        val beforeWs = st.connectionsWs.get()
        val preErrors = st.wsErrors.get()
        val check = try { testRoundTrip(); "ответ resPQ получен" } catch (e: Exception) {
            when (e) {
                is java.net.SocketTimeoutException -> "тайм-аут"
                is java.io.EOFException -> "соединение прервано"
                is javax.net.ssl.SSLException -> "ошибка TLS"
                else -> "не прошёл (${e.javaClass.simpleName})"
            }
        }
        return "До самопроверки: локальных подключений $beforeTotal, ошибочных рукопожатий $beforeBad, использований WS $beforeWs, неудачных попыток WS $preErrors.\n" +
          "Самопроверка DC2: $check. После: WS использован ${st.connectionsWs.get()-beforeWs} раз, ошибок WS ${st.wsErrors.get()-preErrors}.\n" +
          "DC2/DC4 WS:80 без TLS: напрямую попыток ${st.plain80DirectAttempts.get()}, WS установлен ${st.plain80DirectSuccess.get()}; через ByeDPI попыток ${st.plain80SocksAttempts.get()}, WS установлен ${st.plain80SocksSuccess.get()}; ошибок ${st.plain80Failures.get()}, пропущено (лимит/пауза) ${st.plain80Skipped.get()}. WS не подтверждает сообщения и медиа.\n" +
          "DC203 WS без TLS: попыток ${st.plain203Attempts.get()}, установлено ${st.plain203Connected.get()}, ошибок подключения ${st.plain203Errors.get()}.\n" +
          "Прямой WSS: попыток ${st.directAttempts.get()}, успешно ${st.directSuccess.get()}, ошибок ${st.directFail.get()}, защита сокета отказала ${st.directProtectFail.get()}; успех — только WS, не проверка сообщений.\n" +
          "Причины WS-пула (накопительно): SOCKS/TCP ${st.wsFailSocksTcp.get()}, TLS ${st.wsFailTls.get()}, WebSocket ${st.wsFailUpgrade.get()}, из них тайм-аут ${st.wsFailTimeout.get()}, HTTP отказ ${st.wsHttp.get()}. SOCKS/TCP не различает локальный SOCKS и путь до сервера.\n" +
          "WS пул: основной адрес ${st.wsPrimaryConnected.get()}, запасной ${st.wsBackupConnected.get()}; ожидание пула: получено ${st.poolWaitServed.get()}, истекло ${st.poolWaitExpired.get()}; через CF-прокси соединений ${st.connectionsCfproxy.get()}.\n" + st.dcSummary() +
          "\nЭто счётчики соединений, не подтверждение загрузки медиа."
    }
    fun diagnoseDetailed(): String = diagnose() + "\n\nПроверка маршрутов DC2 (только по запросу):\n" + ScoutRouteDiagnostics.run(server.ctx.directSocketProtector) + "\nWS 101 не подтверждает работу сообщений. Секреты и данные аккаунта не записываются."

    private fun testRoundTrip() {
        val tag=MtConst.PROTO_TAG_INTERMEDIATE
        val rnd=Bytes.random(64)
        while ((rnd[0].toInt() and 255)==0xef || MtConst.RESERVED_STARTS.any { rnd.copyOfRange(0,4).contentEquals(it) } || rnd.copyOfRange(4,8).contentEquals(MtConst.RESERVED_CONTINUE)) {
            val fresh=Bytes.random(8); System.arraycopy(fresh,0,rnd,0,8)
        }
        System.arraycopy(tag,0,rnd,56,4);rnd[60]=2; rnd[61]=0
        val enc=AesCtr(Bytes.sha256(rnd.copyOfRange(8,40),settings.secret),rnd.copyOfRange(40,56))
        val encrypted=enc.update(rnd);val init=rnd.copyOf();System.arraycopy(encrypted,56,init,56,8)
        val rev=Bytes.reversed(rnd.copyOfRange(8,56));val dec=AesCtr(Bytes.sha256(rev.copyOfRange(0,32),settings.secret),rev.copyOfRange(32,48))
        val nonce=Bytes.random(16)
        val msg=java.nio.ByteBuffer.allocate(40).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(0).putLong((System.currentTimeMillis()/1000) shl 32).putInt(20).putInt(0xbe7e8ef1.toInt()).put(nonce).array()
        val packet=java.nio.ByteBuffer.allocate(44).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(40).put(msg).array()
        java.net.Socket().use { sock ->
            sock.connect(java.net.InetSocketAddress("127.0.0.1",settings.port),3000);sock.soTimeout=15000
            sock.getOutputStream().apply { write(init+enc.update(packet));flush() }
            val input=java.io.DataInputStream(sock.getInputStream());val a=ByteArray(4);input.readFully(a)
            val length=(Bytes.u32le(dec.update(a),0) and 0x7fffffff).toInt()
            if(length<40 || length>4096)throw java.io.IOException("invalid length")
            val body=ByteArray(length);input.readFully(body);val res=dec.update(body)
            if(Bytes.u32le(res,20).toInt()!=0x05162463 || !nonce.contentEquals(res.copyOfRange(24,40)))throw java.io.IOException("invalid response")
        }
    }
}
