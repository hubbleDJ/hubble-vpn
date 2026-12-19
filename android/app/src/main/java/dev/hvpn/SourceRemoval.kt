package dev.hvpn

// Keep the identity shown in the confirmation, not an object containing live ping results.
// Demo rows have no IDs, so the position must also match.
data class SourceRemoval(val profileId:String, val index:Int, val sourceId:String, val name:String) {
    fun error(profile:Profile?):String? {
        val source=profile?.sources?.getOrNull(index)
        if(profile==null || profile.direct || profile.id!=profileId || source==null ||
            source.id!=sourceId || source.name!=name)
            return "Список конфигураций изменился. Открой его заново."
        if(profile.failed) return "Профиль блокирует трафик после ошибки. Сначала отключи его."
        if(!profile.connected || !source.enabled) return null
        val active=profile.activeNodeId
        fun supplies(item:Source)=item.enabled && item.servers.any { node ->
            node.enabled && item.accepts(node) && if(active!=null) node.id==active else node.id.isEmpty() && node.name==profile.server
        }
        // Subscriptions can contain the same node. The tunnel can stay up if
        // another enabled source still supplies it.
        if(profile.sources.indices.any { it!=index && supplies(profile.sources[it]) }) return null
        return "Конфигурация используется для подключения. Сначала отключи профиль."
    }

    fun applyTo(snapshot:Snapshot):Reply {
        val profile=snapshot.vpn.find { it.id==profileId }
        error(profile)?.let { return Reply(snapshot,error=it) }
        val next=snapshot.profiles.map { p ->
            if(p.id!=profileId) p else p.copy(sources=p.sources.filterIndexed { i,_ -> i!=index })
        }
        return Reply(snapshot.copy(profiles=next))
    }
}
