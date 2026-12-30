package dev.hvpn

internal val Profile.hasCondition get() = !direct && autoConnect && networkRule.isNotEmpty()

// null is a gap between networks, "" is an online but unrecognized network.
internal class ConnectionConditions {
    private data class Decision(val rule:String, val paused:Boolean)
    private var previous=emptyMap<String,Decision>()

    fun clear() { previous=emptyMap() }

    // Only react to a change. Repeated callbacks must not undo a manual stop.
    fun evaluate(state:Snapshot, identity:String?, initial:Boolean=false):Pair<Snapshot,List<Request>> {
        val actions=mutableListOf<Request>()
        val next=mutableMapOf<String,Decision>()
        val profiles=state.profiles.map { p ->
            val old=previous[p.id]
            val rule=if(p.hasCondition)p.networkRule else ""
            val paused=when {
                rule.isEmpty() -> false
                identity==null && old?.rule==rule -> old.paused
                else -> (rule.substringAfter('|')==identity)==rule.startsWith("away|")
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
