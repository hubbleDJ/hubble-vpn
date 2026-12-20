package dev.hvpn

import java.util.UUID

data class ServerFilter(val field:String,val value:String,val exclude:Boolean=false) {
    fun accepts(node:Server):Boolean {
        val matched=if(field=="name") node.name.contains(value,ignoreCase=true)
            else node.parameters[field]?.equals(value,ignoreCase=true)==true
        return matched!=exclude
    }
    companion object {
        val fields=listOf("name","x-durev-block","x-durev-type","x-durev-prio","x-durev-fixed",
            "x-durev-sni-change","concurrency","type","security")
    }
}

internal val Source.family:String get()=when(val protocol=servers.firstOrNull()?.protocol){
    "SSH","WireGuard","Напрямую","OpenVPN"->protocol
    else->"Подписки"
}

internal fun Profile.canLink(item:Source):Boolean {
    if(direct || (item.refreshable && item.servers.isEmpty()) || sources.any { it.libraryId==item.id })return false
    if(sources.isNotEmpty() && (sources+item).any { s->s.servers.any { it.familyID=="cstp" } })return false
    if(sources.isEmpty())return item.family!="Напрямую" || route!=null
    return item.family in listOf("Подписки","OpenVPN") && sources.all { it.family==item.family }
}

internal fun Profile.link(items:List<Source>):Profile {
    var profile=this
    for(item in items) {
        require(profile.canLink(item))
        val copy=item.copy(id=UUID.randomUUID().toString(),libraryId=item.id,filters=emptyList(),
            enabled=true,pushed=false,servers=item.servers.map { it.copy(enabled=true,priority=0,latency=null,error=null) })
        profile=profile.copy(sources=profile.sources+copy,type=item.family)
    }
    return profile
}

// A missing origin is allowed only for legacy archives with no filters.
internal fun Profile.allowed(source:Source,node:Server,archiveRow:Boolean):Boolean {
    if(!archiveRow)return source.accepts(node)
    if(sources.any { live-> live.servers.any { it.id==node.id } })return false
    if(source.libraryId.isEmpty())return sources.none { it.filters.isNotEmpty() } && source.accepts(node)
    return sources.any { it.libraryId==source.libraryId && it.enabled && it.accepts(node) }
}
