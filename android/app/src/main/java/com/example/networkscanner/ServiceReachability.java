package com.example.networkscanner;
import java.net.*;
import java.io.*;
import javax.net.ssl.SSLException;
/** Anonymous HTTPS response only, through Scout's local HTTP inbound; not an app or TUN test. */ final class ServiceReachability {
    static final class Result {
        final String text;
        final int color;
        Result(String text, int color) {
            this.text = text;
            this.color = color;
            }
        }
    static final int OK = 0xff8ad2ae, WARN = 0xffe0c080, BAD = 0xffe2a7a7, NEUTRAL = 0xff9ba9ba;
    static String endpoint(String id) {
        switch (id) {
            case "youtube" : return "https://www.youtube.com/";
            case "discord" : return "https://discord.com/";
            case "instagram" : return "https://www.instagram.com/";
            default : throw new IllegalArgumentException("unknown service");
            }
        }
    static Result classify(int status) {
        if (status >= 200 && status <= 399) return new Result("HTTPS ответил", OK);
        if (status >= 400 && status <= 499) return new Result("HTTP " + status, BAD);
        if (status >= 500 && status <= 599) return new Result("HTTP " + status, BAD);
        return new Result("Нет HTTP-ответа", WARN);
        }
    static Result probe(String id) {
        try {
            return probeUrl(new URL(endpoint(id)), new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 19992)));
            } catch (Exception e) {
            return new Result("Ошибка проверки", BAD);
            }
        }
    // Test harness can substitute a loopback proxy; production always uses probe() and HTTPS allowlist.
    static Result probeUrl(URL url, Proxy proxy) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) url.openConnection(proxy);
            c.setConnectTimeout(4000);
            c.setReadTimeout(5000);
            c.setInstanceFollowRedirects(false);
            c.setRequestMethod("HEAD");
            c.setUseCaches(false);
            return classify(c.getResponseCode());
            } catch (SSLException e) {
            return new Result("Ошибка TLS", BAD);
            } catch (SocketTimeoutException e) {
            return new Result("Тайм-аут", BAD);
            } catch (IOException e) {
            return new Result("Нет ответа", BAD);
            } catch (Exception e) {
            return new Result("Ошибка проверки", BAD);
            } finally {
            if (c != null) c.disconnect();
            }
        }
    }
