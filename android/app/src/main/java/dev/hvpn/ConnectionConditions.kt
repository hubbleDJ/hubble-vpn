package dev.hvpn

data class KnownNetwork(val name:String="", val ssid:String="", val mac:String="",
                        val gateway:String="", val subnet:String="", val certificate:String="") {
    fun pattern()=copy(name="")
    fun matchesLink(n:KnownNetwork)=(ssid.isEmpty() || ssid==n.ssid) &&
        (mac.isEmpty() || mac==n.mac) && (gateway.isEmpty() || gateway==n.gateway && subnet==n.subnet)
    fun matches(n:KnownNetwork)=matchesLink(n) && (certificate.isEmpty() || certificate==n.certificate)
    fun summary()=listOf(ssid,mac,gateway,subnet,certificate).filter { it.isNotEmpty() }.joinToString(" · ")
}
data class NetworkFilter(val network:KnownNetwork,val exclude:Boolean=false)

internal fun List<NetworkFilter>.allows(n:KnownNetwork):Boolean {
    if(any { it.exclude && it.network.matches(n) })return false
    return none { !it.exclude } || any { !it.exclude && it.network.matches(n) }
}

// Embedded patterns travel with a profile. Resolve their display names locally.
internal fun Snapshot.withNetworks():Snapshot {
    val catalog=(knownNetworks+vpn.flatMap { p->p.networkFilters.map { it.network } }).distinctBy { it.pattern() }
    val byPattern=catalog.associateBy { it.pattern() }
    return copy(knownNetworks=catalog,profiles=profiles.map { p->
        if(p.networkFilters.isEmpty())p else p.copy(networkFilters=p.networkFilters.map {
            it.copy(network=byPattern.getValue(it.network.pattern()))
        })
    })
}

internal val Profile.hasCondition get() = !direct && autoConnect && networkFilters.isNotEmpty()

// null is a gap between networks. An empty observation is online but unrecognized.
internal class ConnectionConditions {
    private data class Decision(val rule:List<NetworkFilter>, val paused:Boolean)
    private var previous=emptyMap<String,Decision>()

    fun clear() { previous=emptyMap() }

    // Only react to a change. Repeated callbacks must not undo a manual stop.
    fun evaluate(state:Snapshot, identity:KnownNetwork?, initial:Boolean=false):Pair<Snapshot,List<Request>> {
        val actions=mutableListOf<Request>()
        val next=mutableMapOf<String,Decision>()
        val profiles=state.profiles.map { p ->
            val old=previous[p.id]
            val rule=if(p.hasCondition)p.networkFilters else emptyList()
            val paused=when {
                rule.isEmpty() -> false
                identity==null && old?.rule==rule -> old.paused
                else -> !rule.allows(identity ?: KnownNetwork())
            }
            val decision=Decision(rule,paused)
            if(rule.isNotEmpty()) next[p.id]=decision
            val row=p.copy(networkPaused=paused)
            if(!initial && decision!=old && (old!=null || rule.isNotEmpty())) {
                if(paused && p.inUse) actions+=Request(Command.DISCONNECT,p.id)
                if(!paused && row.canAutoConnect()) actions+=Request(Command.CONNECT,p.id)
            }
            row
        }
        previous=next
        return state.copy(profiles=profiles) to actions.sortedBy { it.command!=Command.DISCONNECT }
    }
}
