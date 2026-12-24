package com.example.networkscanner.tuntest;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Random;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Independent TUN-path checker. Separate applicationId on purpose: VPN Scout
 * disallows only its own package, so when Scout's VPN is on, this app's
 * traffic goes through TUN -> HEV -> Xray -> ByeDPI like any other app.
 *
 * Every stage is reported separately (DNS / TCP / TLS / HTTP) so the log can
 * answer "where did it stop" without recording device addresses, accounts or
 * traffic contents. A passing stage here proves the network path only —
 * never that the real YouTube/Discord/Telegram apps work.
 */
public class MainActivity extends Activity {
    private TextView logView;
    private Button runButton, shareButton;
    private final StringBuilder logBuffer = new StringBuilder();
    private volatile boolean running = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(this);
        title.setText("Scout TUN Test\nЗапустите VPN Scout, затем нажмите кнопку. Этот тест идёт тем же путём, что и другие приложения.");
        root.addView(title);
        runButton = new Button(this);
        runButton.setText("Запустить проверки");
        runButton.setOnClickListener(v -> startRun());
        root.addView(runButton);
        shareButton = new Button(this);
        shareButton.setText("Поделиться журналом");
        shareButton.setEnabled(false);
        shareButton.setOnClickListener(v -> shareLog());
        root.addView(shareButton);
        logView = new TextView(this);
        logView.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(logView);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
    }

    private void startRun() {
        if (running) return;
        running = true;
        runButton.setEnabled(false);
        shareButton.setEnabled(false);
        synchronized (logBuffer) {
            logBuffer.setLength(0);
        }
        logView.setText("");
        Thread t = new Thread(this::runAll, "tun-test");
        t.setDaemon(true);
        t.start();
    }

    private void shareLog() {
        String text;
        synchronized (logBuffer) {
            text = logBuffer.toString();
        }
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_SUBJECT, "Scout TUN test");
        send.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(send, "Отправить журнал"));
    }

    private void log(String line) {
        synchronized (logBuffer) {
            logBuffer.append(line).append('\n');
        }
        runOnUiThread(() -> logView.append(line + "\n"));
    }

    private void runAll() {
        try {
            log("=== Scout TUN Test, " + new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT).format(new java.util.Date()) + " ===");
            log("Среда: " + environment());
            for (String host : new String[] {"www.youtube.com", "discord.com", "web.telegram.org"}) {
                log(dnsResolve(host));
            }
            log(udpDns("1.1.1.1", "UDP DNS -> публичный резолвер 1.1.1.1"));
            InetAddress systemDns = systemDnsServer();
            if (systemDns != null) log(udpDns(systemDns.getHostAddress(), "UDP DNS -> системный сервер активной сети"));
            else log("UDP DNS -> системный сервер: не определён (нет DNS у активной сети)");
            log(tcpConnect("www.youtube.com"));
            log(tlsHandshake("www.youtube.com"));
            log(tlsHandshake("discord.com"));
            log(https("https://www.gstatic.com/generate_204", 0));
            log(https("https://www.youtube.com/", 32768));
            log(https("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", 262144));
            log(https("https://discord.com/", 32768));
            log(https("https://discord.com/api/v10/gateway", 4096));
            log(https("https://web.telegram.org/", 16384));
            log(telegramTcp());
            log("Итог: этапы выше разделяют DNS / TCP / TLS / HTTP. Успех сетевых этапов не означает работу приложений YouTube, Discord или Telegram.");
        } catch (Throwable e) {
            log("Сбой теста: " + kind(e));
        } finally {
            saveLog();
            running = false;
            runOnUiThread(() -> {
                runButton.setEnabled(true);
                shareButton.setEnabled(true);
            });
        }
    }

    private void saveLog() {
        try (FileOutputStream out = openFileOutput("scout-tun-test.txt", MODE_PRIVATE)) {
            String text;
            synchronized (logBuffer) {
                text = logBuffer.toString();
            }
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }
    }

    private String environment() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return "сеть недоступна";
            Network active = cm.getActiveNetwork();
            NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
            if (caps == null) return "активная сеть не определена";
            String kind = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? "через VPN (TUN)"
                    : caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "мобильная"
                    : caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi" : "другая";
            return kind + ", validated=" + caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        } catch (Exception e) {
            return "ошибка снимка сети (" + e.getClass().getSimpleName() + ")";
        }
    }

    private InetAddress systemDnsServer() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return null;
            Network active = cm.getActiveNetwork();
            LinkProperties props = active == null ? null : cm.getLinkProperties(active);
            if (props == null) return null;
            for (InetAddress a : props.getDnsServers()) return a;
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private static String kind(Throwable e) {
        if (e instanceof UnknownHostException) return "DNS: имя не разрешилось";
        if (e instanceof SocketTimeoutException) return "тайм-аут";
        if (e instanceof SSLException) return "TLS";
        if (e instanceof java.net.ConnectException) return "TCP: соединение отклонено/недоступно";
        if (e instanceof java.io.EOFException) return "обрыв соединения";
        return e.getClass().getSimpleName();
    }

    private static String ms(long startNanos) {
        return ((System.nanoTime() - startNanos) / 1000000) + " мс";
    }

    /** Stage 1: name resolution as seen by a third-party app on this network path. */
    private String dnsResolve(String host) {
        long started = System.nanoTime();
        try {
            InetAddress[] all = InetAddress.getAllByName(host);
            int v4 = 0, v6 = 0;
            for (InetAddress a : all) {
                if (a instanceof Inet4Address) v4++;
                else if (a instanceof Inet6Address) v6++;
            }
            return "DNS " + host + ": OK, адресов " + all.length + " (IPv4 " + v4 + ", IPv6 " + v6 + "), " + ms(started);
        } catch (Exception e) {
            return "DNS " + host + ": НЕ РАЗРЕШИЛОСЬ (" + kind(e) + "), " + ms(started);
        }
    }

    /** Stage 2: raw UDP DNS query (3rd-party app path, not the proxy's own DNS). */
    private String udpDns(String serverIp, String label) {
        long started = System.nanoTime();
        DatagramSocket socket = null;
        try {
            int id = new Random().nextInt(65536);
            ByteArrayOutputStream q = new ByteArrayOutputStream();
            q.write((id >> 8) & 255);
            q.write(id & 255);
            q.write(new byte[] {1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
            for (String part : "www.youtube.com".split("\\.")) {
                byte[] b = part.getBytes(StandardCharsets.US_ASCII);
                q.write(b.length);
                q.write(b);
            }
            q.write(0);
            q.write(new byte[] {0, 1, 0, 1});
            byte[] payload = q.toByteArray();
            socket = new DatagramSocket();
            socket.setSoTimeout(6000);
            socket.send(new DatagramPacket(payload, payload.length, InetAddress.getByName(serverIp), 53));
            byte[] buf = new byte[2048];
            DatagramPacket reply = new DatagramPacket(buf, buf.length);
            socket.receive(reply);
            byte[] r = reply.getData();
            if (r.length < 12) return label + ": короткий ответ, " + ms(started);
            int rcode = r[3] & 0x0f;
            int answers = ((r[6] & 255) << 8) | (r[7] & 255);
            return label + ": ответ получен, rcode=" + rcode + ", ответов=" + answers + ", " + ms(started);
        } catch (Exception e) {
            return label + ": НЕТ ОТВЕТА (" + kind(e) + "), " + ms(started);
        } finally {
            if (socket != null) socket.close();
        }
    }

    /** Stage 3: bare TCP connect to 443. */
    private String tcpConnect(String host) {
        long started = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, 443), 8000);
            return "TCP " + host + ":443: подключено, " + ms(started);
        } catch (Exception e) {
            return "TCP " + host + ":443: НЕТ СОЕДИНЕНИЯ (" + kind(e) + "), " + ms(started);
        }
    }

    /** Stage 4: TLS handshake with hostname verification, no HTTP yet. */
    private String tlsHandshake(String host) {
        long started = System.nanoTime();
        Socket raw = null;
        try {
            raw = new Socket();
            raw.connect(new InetSocketAddress(host, 443), 8000);
            SSLSocket ssl = (SSLSocket) SSLSocketFactory.getDefault().createSocket(raw, host, 443, false);
            raw = null; // ownership passed to the SSLSocket
            try {
                ssl.setSoTimeout(10000);
                javax.net.ssl.SSLParameters params = ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(params);
                ssl.startHandshake();
                String proto = ssl.getSession().getProtocol();
                return "TLS " + host + ": handshake OK (" + proto + "), " + ms(started);
            } finally {
                ssl.close();
            }
        } catch (Exception e) {
            return "TLS " + host + ": НЕ ЗАВЕРШЁН (" + kind(e) + "), " + ms(started);
        } finally {
            if (raw != null) try {
                raw.close();
            } catch (Exception ignored) {
            }
        }
    }

    /** Stage 5: full HTTPS request through the current path (TUN when VPN is on), redirects followed manually with host-only reporting. */
    private String https(String url, int limitBytes) {
        long started = System.nanoTime();
        String current = url;
        StringBuilder hops = new StringBuilder();
        for (int hop = 0; hop <= 4; hop++) {
            HttpURLConnection c = null;
            try {
                c = (HttpURLConnection) new URL(current).openConnection(Proxy.NO_PROXY);
                c.setConnectTimeout(8000);
                c.setReadTimeout(10000);
                c.setInstanceFollowRedirects(false);
                c.setRequestProperty("User-Agent", "ScoutTunTest/0.1");
                int code = c.getResponseCode();
                if (code >= 300 && code < 400 && hop < 4) {
                    String location = c.getHeaderField("Location");
                    if (location == null || location.isEmpty()) {
                        return "HTTP " + hostOf(url) + ": код " + code + " без адреса перенаправления, " + ms(started);
                    }
                    URL next = new URL(new URL(current), location);
                    if (hops.length() > 0) hops.append(" -> ");
                    hops.append(next.getHost());
                    current = next.toString();
                    continue;
                }
                long count = 0;
                String type = c.getContentType();
                if (code != 204 && limitBytes > 0) {
                    InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
                    if (in != null) try (InputStream body = in) {
                        byte[] buf = new byte[8192];
                        int n;
                        while (count < limitBytes && (n = body.read(buf, 0, (int) Math.min(buf.length, limitBytes - count))) > 0) {
                            count += n;
                        }
                    }
                }
                String via = hops.length() > 0 ? " (редиректы: " + hops + ")" : "";
                return "HTTP " + hostOf(url) + ": код " + code + ", тело " + count + " байт"
                        + (type != null ? ", тип " + type : "") + via + ", " + ms(started);
            } catch (Exception e) {
                return "HTTP " + hostOf(url) + ": ОСТАНОВКА НА HTTPS (" + kind(e) + "), " + ms(started);
            } finally {
                if (c != null) c.disconnect();
            }
        }
        return "HTTP " + hostOf(url) + ": больше 4 перенаправлений, " + ms(started);
    }

    private static String hostOf(String url) {
        try {
            String h = new URL(url).getHost();
            return h == null || h.isEmpty() ? url : h;
        } catch (Exception e) {
            return url;
        }
    }

    /** TCP-only reachability of a Telegram DC bootstrap address. Not MTProto, not a login test. */
    private String telegramTcp() {
        long started = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("149.154.167.51", 443), 8000);
            return "Telegram DC2 TCP:443: подключено (только TCP, не MTProto и не вход), " + ms(started);
        } catch (Exception e) {
            return "Telegram DC2 TCP:443: НЕТ СОЕДИНЕНИЯ (" + kind(e) + "), " + ms(started);
        }
    }
}
