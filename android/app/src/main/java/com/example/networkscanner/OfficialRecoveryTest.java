package com.example.networkscanner;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Predicate;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
/**
 * Reconstructed in this tree: VpnTunnelService.checkOfficialRecovery() calls
 * this class, but it was missing from the 0.96 snapshot, so the snapshot
 * could not compile at all. Semantics follow the call site and its audit
 * texts: a short, direct, unauthenticated obfuscated2 resPQ probe to the
 * official Telegram DCs over a VPN-protected socket (no ByeDPI/Xray chain,
 * no account, no auth key, no proxy secret, no user traffic). DC addresses
 * stay in code only and are not printed into the journal report.
 */
final class OfficialRecoveryTest {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String[][] TARGETS = {
        {"DC4", "149.154.167.91"},
        {"DC1", "149.154.175.50"}
        };

    static String run(Predicate<Socket> protector) {
        StringBuilder out = new StringBuilder("Официальный резерв Telegram: прямое защищённое соединение без локального движка обхода, без аккаунта.");
        if (protector == null) {
            out.append("\nЗащищённый сокет недоступен: проверка не выполнена.");
            return out.toString();
            }
        for (String[] target : TARGETS) {
            String line = attempt(target[0], target[1], protector);
            out.append("\n").append(line);
            if (line.contains("ответ проверен")) break;
            }
        out.append("\nЭто только сетевая проба resPQ: вход, сообщения, медиа и звонки не проверены.");
        return out.toString();
        }

    private static String attempt(String label, String ip, Predicate<Socket> protector) {
        long started = System.nanoTime();
        String stage = "подготовка защищённого сокета";
        try (Socket socket = new Socket()) {
            if (!protector.test(socket)) return label + ": " + stage + " отклонена VPN, " + elapsed(started);
            stage = "прямое TCP-подключение";
            socket.connect(new InetSocketAddress(ip, 443), 6000);
            socket.setSoTimeout(6000);
            stage = "шифрование и отправка resPQ";
            byte[] seed = new byte[64];
            do {
                RANDOM.nextBytes(seed);
                } while (!allowed(seed));
            Arrays.fill(seed, 56, 60, (byte) 0xef);
            byte[] reverse = new byte[48];
            for (int i = 0; i < 48; i++) reverse[i] = seed[55 - i];
            Cipher enc = aes(Arrays.copyOfRange(seed, 8, 40), Arrays.copyOfRange(seed, 40, 56));
            Cipher dec = aes(Arrays.copyOfRange(reverse, 0, 32), Arrays.copyOfRange(reverse, 32, 48));
            byte[] encrypted = enc.update(seed);
            if (encrypted == null || encrypted.length != 64) throw new IOException("cipher header");
            byte[] nonce = new byte[16];
            RANDOM.nextBytes(nonce);
            ByteArrayOutputStream msg = new ByteArrayOutputStream();
            msg.write(new byte[8]);
            long mid = (System.currentTimeMillis() / 1000L) << 32;
            for (int i = 0; i < 8; i++) msg.write((int) (mid >>> (8 * i)) & 255);
            msg.write(le(20));
            msg.write(le(0xbe7e8ef1));
            msg.write(nonce);
            byte[] body = msg.toByteArray();
            ByteArrayOutputStream plain = new ByteArrayOutputStream();
            plain.write(body.length / 4);
            plain.write(body);
            byte[] payload = enc.update(plain.toByteArray());
            if (payload == null) throw new IOException("cipher payload");
            ByteArrayOutputStream wire = new ByteArrayOutputStream();
            wire.write(seed, 0, 56);
            wire.write(encrypted, 56, 8);
            wire.write(payload);
            socket.getOutputStream().write(wire.toByteArray());
            socket.getOutputStream().flush();
            stage = "ожидание и проверка ответа resPQ";
            InputStream in = socket.getInputStream();
            int first = dec.update(readExact(in, 1))[0] & 255;
            int length;
            if (first == 127) {
                byte[] z = dec.update(readExact(in, 3));
                length = (z[0] & 255) | ((z[1] & 255) << 8) | ((z[2] & 255) << 16);
                } else length = first;
            length *= 4;
            if (length < 40 || length > 4096) throw new IOException("length");
            byte[] answer = dec.update(readExact(in, length));
            if (answer == null || !Arrays.equals(Arrays.copyOfRange(answer, 0, 8), new byte[8])
                    || !Arrays.equals(Arrays.copyOfRange(answer, 20, 24), le(0x05162463))
                    || !Arrays.equals(Arrays.copyOfRange(answer, 24, 40), nonce)) throw new IOException("response");
            return label + ": прямой TCP установлен, ответ проверен, " + elapsed(started);
            } catch (Exception e) {
            return label + ": этап \"" + stage + "\" не завершён (" + kind(e) + "), " + elapsed(started);
            }
        }

    private static String elapsed(long started) {
        return ((System.nanoTime() - started) / 1000000) + " мс";
        }

    private static String kind(Exception e) {
        if (e instanceof java.net.SocketTimeoutException) return "тайм-аут";
        if (e instanceof java.net.ConnectException) return "соединение отклонено/недоступно";
        if (e instanceof java.net.NoRouteToHostException) return "нет маршрута";
        if (e instanceof EOFException) return "соединение закрыто";
        return e.getClass().getSimpleName().toLowerCase(Locale.ROOT);
        }

    private static byte[] readExact(InputStream in, int n) throws IOException {
        byte[] buffer = new byte[n];
        int offset = 0;
        while (offset < n) {
            int read = in.read(buffer, offset, n - offset);
            if (read < 0) throw new EOFException();
            offset += read;
            }
        return buffer;
        }

    private static byte[] le(int n) {
        return new byte[] {
            (byte) n, (byte) (n >>> 8), (byte) (n >>> 16), (byte) (n >>> 24) };
        }

    private static Cipher aes(byte[] key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return cipher;
        }

    private static boolean allowed(byte[] seed) {
        int first = seed[0] & 255;
        if (first == 0xef) return false;
        if (seed[4] == 0 && seed[5] == 0 && seed[6] == 0 && seed[7] == 0) return false;
        int value = (seed[0] & 255) | ((seed[1] & 255) << 8) | ((seed[2] & 255) << 16) | ((seed[3] & 255) << 24);
        return value != 0x44414548 && value != 0x54534f50 && value != 0x20544547 && value != 0x4954504f
                && value != 0xeeeeeeee && value != 0xdddddddd && value != 0x02010316;
        }
    }
