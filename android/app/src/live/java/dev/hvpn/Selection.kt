package dev.hvpn

internal const val SETTINGS_ID="settings"
internal const val DATABASES_ID="databases"
internal fun List<Rules>.geoCodes()=flatMap { it.entries.values.flatten() }.filter { it.startsWith("geoip:") || it.startsWith("geosite:") }.toSet()

internal fun Snapshot.items():Set<String> = buildSet {
    if(network!=null) add(SETTINGS_ID)
    if(databases) add(DATABASES_ID)
    addAll(geoNames.keys)
    library.forEach { add(it.id) }
    for(p in profiles) {
        if(p.sources.isEmpty() && p.archive.isEmpty() && (!p.direct || p.hasDirectSettings)) add(p.id)
        for(s in p.sources+p.archive) add(s.id)
    }
    sets.forEach { add(it.id) }
    stored.forEach { add(it.id) }
}

internal fun Snapshot.linkedSourceIds()=vpn.flatMap { p -> p.sources.map { it.libraryId } }.toSet()

internal fun Snapshot.selected(ids:Set<String>):Snapshot {
    val chosen=profiles.mapNotNull { p ->
        if(p.sources.isEmpty() && p.archive.isEmpty()) return@mapNotNull p.takeIf { (!p.direct || p.hasDirectSettings) && p.id in ids }
        val sources=p.sources.filter { it.id in ids }
        val archive=p.archive.filter {it.id in ids}
        if(sources.isEmpty()&&archive.isEmpty()) null else p.copy(sources=sources,archive=archive)
    }
    val required=chosen.flatMap { listOfNotNull(it.route,it.privateRoute) }.toSet()
    val rules=sets.filter { it.id in ids || it.id in required }
    val geo=rules.geoCodes()
    val linked=chosen.flatMap { p -> p.sources.map { it.libraryId } }.toSet()
    return Snapshot(chosen,rules,library=library.filter { it.id in ids || it.id in linked },stored=stored.filter { it.id in ids },network=network.takeIf { SETTINGS_ID in ids },
        geoNames=geoNames.filterKeys { it in ids || it in geo },databases=databases && DATABASES_ID in ids)
}

internal fun Snapshot.merged(incoming:Snapshot,sync:Boolean=false):Snapshot {
    fun unique(name:String,used:MutableSet<String>):String {
        if(used.none { it.trim().equals(name.trim(),ignoreCase=true) }) {
            used.add(name)
            return name
        }
        var n=1
        while(true) {
            val copy=name.take(63)+" · копия "+n++
            if(used.none { it.trim().equals(copy,ignoreCase=true) }) {
                used.add(copy)
                return copy
            }
        }
    }
    val names=(profiles.map { it.name }+stored.map { it.name }).toMutableSet()
    val additions=incoming.vpn.map { it.copy(name=unique(it.name,names)) }
    val shelf=incoming.stored.map { it.copy(name=unique(it.name,names)) }
    val ruleNames=sets.map { it.name }.toMutableSet()
    val extra=incoming.sets.map { it.copy(name=unique(it.name,ruleNames)) }.toMutableList()
    var direct=profiles.single { it.direct }
    val general=incoming.profiles.find { it.direct }
    if(general!=null) {
        val checks=(direct.checks+general.checks).distinct()
        if(checks.size>50)throw Problem("В общем профиле больше 50 проверок доступа.")
        direct=direct.copy(checks=checks,autoConnect=direct.autoConnect || general.autoConnect,
            icon=general.icon.takeIf { general.iconKey.isNotEmpty() } ?: direct.icon)
    }
    var retained=sets
    val next=general?.route
    if(next!=null) {
        val rules=extra.single { it.id==next }
        val old=sets.find { it.id==direct.route }
        if(old==null) direct=direct.copy(route=next)
        else {
            val combined=(old[Action.BLOCK]+rules[Action.BLOCK]).distinct()
            // A scheduled import includes the direct profile on each update.
            // Reuse its private rule set and never weaken existing blocks.
            val dedicated=sync && additions.none { it.route==next || it.privateRoute==next }
            if(dedicated)extra.remove(rules)
            if(dedicated && old[Action.BLOCK]!=combined && (vpn+additions).none { it.route==old.id || it.privateRoute==old.id }) {
                retained=sets.map { if(it==old)old.copy(entries=old.entries+(Action.BLOCK to combined)) else it }
            } else if(combined!=old[Action.BLOCK]) {
                val id="route-"+java.util.UUID.randomUUID()
                extra+=Rules(id,unique("Общий",ruleNames),R.drawable.i_waypoints,mapOf(Action.BLOCK to combined))
                direct=direct.copy(route=id)
            }
        }
    }
    return copy(profiles=vpn+additions+direct,sets=retained+extra,stored=stored+shelf,library=library+incoming.library,network=incoming.network ?: network,
        geoNames=incoming.geoNames+geoNames,databases=databases || incoming.databases)
}
