package com.example.networkscanner;
import java.util.*;
/** Laboratory plan, no server addresses or credentials. Each group is an atomic method. */ public final class ServicePlanner {
    static final String[] YOUTUBE = {
        "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "youtubei.googleapis.com" };
    static final String[] DISCORD = {
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com" };
    static final String[] [] METHODS = {
        {
            "--split", "1+s", "--disorder", "3+s", "--oob", "1+s" }, {
            "--oob", "1", "--tlsrec", "-5+se" }, {
            "--tlsrec", "0+sm" }, {
            "--disoob", "1", "--disorder", "3+s" }, {
            "--disorder", "1", "--tlsrec", "1+s" }, {
            "--split", "1+s", "--disorder", "3+s" }, {
            "--oob", "3+s" }
        };
    static void addGroup(ArrayList < String > out, String[] hosts, int method) {
        if (method < 0) return;
        out.add("--hosts");
        out.add(":" + String.join(" ", hosts));
        Collections.addAll(out, METHODS[ method]);
        Collections.addAll(out, "--auto", "none");
        }
    public static ArrayList < String > build(String engine, int port, int youtube, int discord) {
        if (engine == null || engine.isEmpty() || port < 1 || port > 65535 || youtube < - 1 || youtube >= METHODS.length || discord < - 1 || discord >= METHODS.length) throw new IllegalArgumentException();
        ArrayList < String > out = new ArrayList < > (Arrays.asList(engine, "--ip", "127.0.0.1", "--port", Integer.toString(port)));
        addGroup(out, YOUTUBE, youtube);
        addGroup(out, DISCORD, discord);
        return out;
        }
    }
