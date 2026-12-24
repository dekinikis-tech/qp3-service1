package com.example.networkscanner;
/** Payload-free event aggregator. These counters do not identify the owning app. */ final class VoiceTraceCounts {
    private int discoverySent, discoveryReply, stunSent, stunReply;
    synchronized void accept(String line) {
        if (line == null) return;
        switch (line) {
            case "SCOUT_VOICE_TRACE discovery_sent" : discoverySent ++;
            break;
            case "SCOUT_VOICE_TRACE discovery_reply" : discoveryReply ++;
            break;
            case "SCOUT_VOICE_TRACE stun_sent" : stunSent ++;
            break;
            case "SCOUT_VOICE_TRACE stun_reply" : stunReply ++;
            break;
            default : break;
            }
        }
    synchronized String summary() {
        return "UDP-пакеты: запросы/ответы IP-discovery " + discoverySent + "/" + discoveryReply + ", STUN " + stunSent + "/" + stunReply + "; приложение-источник не определено";
        }
    }
