package dev.hvpn

import java.util.UUID

// Apply file routes once, when an existing library bundle is first attached.
internal fun Snapshot.withAttachedRules(previous:Snapshot,read:(Source)->List<String>):Snapshot {
    var result=this
    for(profile in vpn) {
        val old=previous.profiles.find { it.id==profile.id }?.sources.orEmpty()
        val rules=profile.sources.filter { s->
            s.family=="OpenVPN" && s.libraryId.isNotBlank() && old.none { it.id==s.id }
        }.flatMap(read)
        if(rules.isNotEmpty()) result=result.withLocalRules(profile,rules)
    }
    return result
}

// The first PUSH for a bundle goes into the owning profile's custom rules.
// A shared set stays selected and is never mutated. A later reconnect must
// not bring back rules the user has since removed.
internal fun Snapshot.withLocalRules(profile:Profile, incoming:List<String>, node:String?=null):Snapshot {
    val index=if(node==null) -1 else profile.sources.indexOfFirst { s->
        s.enabled && s.servers.any { it.enabled && it.id==node && it.protocol=="OpenVPN" }
    }
    if(node!=null && (index<0 || profile.sources[index].pushed)) return this
    if(incoming.isEmpty() && node==null) return this
    val current=sets.find {it.id==profile.privateRoute}
    val own=if(incoming.isEmpty()) current else {
        val rules=current ?: Rules(UUID.randomUUID().toString(),profile.name+" · свои",R.drawable.i_waypoints)
        val lines=(rules[Action.VIA]+incoming).distinct()
        if(lines.size>500) throw Problem("В профиле больше 500 правил. Проверь маршруты OpenVPN.")
        rules.replace(Action.VIA,lines)
    }
    val updated=profile.copy(
        sources=profile.sources.mapIndexed { i,s -> if(i==index) s.copy(pushed=true) else s },
        privateRoute=own?.id,route=profile.route ?: own?.id
    )
    return copy(profiles=profiles.map {if(it.id==profile.id) updated else it},
        sets=if(own==null) sets else if(current==null) sets+own else sets.map {if(it.id==own.id) own else it})
}
