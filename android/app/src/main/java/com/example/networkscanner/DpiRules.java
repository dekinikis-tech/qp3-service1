package com.example.networkscanner;
import java.util.*;
final class DpiRules {
    static volatile int instagramMethod = - 1;
    static volatile int instagramCdnMethod = - 1;
    static ArrayList < String > build(String enginePath, int port, List < TelegramAuto.Choice > telegram, int selected, GatewayAuto.Choice gateway, DiscordRestAuto.Choice rest, DiscordMediaAuto.Choice media, DiscordMediaAuto.Choice cdn, boolean discord) {
        java.util.ArrayList < String > cmd = new java.util.ArrayList < > (java.util.Arrays.asList(enginePath, "--ip", "127.0.0.1", "--port", Integer.toString(port)));
        for (TelegramAuto.Choice tc : telegram) {
            if (tc.method >= 0) {
                cmd.addAll(java.util.Arrays.asList("--ipset", ":" + tc.ip));
                cmd.addAll(java.util.Arrays.asList(TelegramAuto.FLAGS[ tc.method]));
                cmd.addAll(java.util.Arrays.asList("--auto", "none"));
                }
            }
        if (selected >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":ytimg.com"));
            cmd.addAll(java.util.Arrays.asList(PreviewAuto.flags(selected)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (gateway != null && gateway.method >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":gateway.discord.gg"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(gateway.method)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        else {
            // Selector found nothing this run (e.g. stricter padded
            // probes): unverified strong method instead of the plain
            // catch-all, which stalls these hosts at ~517 bytes.
            cmd.addAll(java.util.Arrays.asList("--hosts", ":gateway.discord.gg"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(11)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (rest != null && rest.method >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":discord.com"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(rest.method)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        else {
            // Selector found nothing this run (e.g. stricter padded
            // probes): unverified strong method instead of the plain
            // catch-all, which stalls these hosts at ~517 bytes.
            cmd.addAll(java.util.Arrays.asList("--hosts", ":discord.com"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(11)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (media != null && media.method >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":media.discordapp.net"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(media.method)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        else {
            // Selector found nothing this run (e.g. stricter padded
            // probes): unverified strong method instead of the plain
            // catch-all, which stalls these hosts at ~517 bytes.
            cmd.addAll(java.util.Arrays.asList("--hosts", ":media.discordapp.net"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(11)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (cdn != null && cdn.method >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":cdn.discordapp.com"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(cdn.method)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (discord && rest != null && rest.method >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":discord.gg discordapp.com discordapp.net discord.media discordcdn.com"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(rest.method)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (instagramMethod >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":www.instagram.com"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(instagramMethod)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        if (instagramCdnMethod >= 0) {
            cmd.addAll(java.util.Arrays.asList("--hosts", ":static.cdninstagram.com"));
            cmd.addAll(java.util.Arrays.asList(DiscordMediaAuto.flags(instagramCdnMethod)));
            cmd.addAll(java.util.Arrays.asList("--auto", "none"));
            }
        cmd.addAll(java.util.Arrays.asList("--tlsrec", "1+s"));
        return cmd;
        }
    }
