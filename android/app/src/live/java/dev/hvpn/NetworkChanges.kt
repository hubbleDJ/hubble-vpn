package dev.hvpn

internal enum class NetworkEvent(val command:String) {
    LOST("network-down"), RESTORED("network-up"), DNS("status")
}

// ConnectivityManager delivers callbacks in order. A late loss of the old
// network after a Wi-Fi/Ethernet or cellular handoff must not stop the new one.
internal class NetworkChanges<T:Any>(private var current:T?) {
    private var validated:Boolean?=null

    fun lost(network:T):NetworkEvent? {
        if(network!=current)return null
        current=null
        validated=null
        return NetworkEvent.LOST
    }

    fun properties(network:T):NetworkEvent {
        if(current==network)return NetworkEvent.DNS
        current=network
        validated=null
        return NetworkEvent.RESTORED
    }

    fun validation(network:T,online:Boolean):NetworkEvent? {
        if(network!=current)return null
        val restored=validated==false && online
        validated=online
        return if(restored) NetworkEvent.RESTORED else null
    }
}

// Subscription recovery belongs to the engine. A WireGuard socket is bound
// to the old network. Never reopen a stopped profile or replay a login.
internal fun Profile.resumeOnNetwork():Boolean {
    if(direct || needsAuth || otp || hasSelection || retrying)return false
    return failed || (connected && sources.any { s->s.enabled && s.servers.any { it.enabled && it.protocol=="WireGuard" } })
}
