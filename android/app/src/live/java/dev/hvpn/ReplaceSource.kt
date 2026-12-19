package dev.hvpn

// Replace the library snapshot and all bindings in one catalog transaction.
// Old archive entries are separate snapshots, never aliases of the new payload.
internal fun Snapshot.replaceSource(id:String,parsed:Source,name:String,kind:String,material:Material,
                                    materials:MutableMap<String,Material>):Snapshot {
    val old=library.singleOrNull { it.id==id && !it.refreshable } ?: throw Problem("Источник недоступен.")
    if(old.family!=parsed.family) throw Problem("Выбери конфигурацию того же типа.")
    val checked=copy(library=library-old).withLocalSource(parsed,name,kind,material,materials).library.last()
        .copy(id=id,libraryId=id)
    val affected=vpn.filter { p->p.sources.any {it.libraryId==id} }
    if(affected.any { it.connected || it.failed || it.retrying })throw Problem("Сначала отключи профили, которые используют этот источник.")
    materials[id]=material
    val next=profiles.map { p ->
        if(p !in affected)return@map p
        val sources=p.sources.map bindingLoop@ { binding->
            if(binding.libraryId!=id)return@bindingLoop binding
            materials[binding.id]=material
            val previous=binding.servers.associateBy {it.id}
            val servers=checked.servers.map { node->
                val before=previous[node.id] ?: binding.servers.singleOrNull()?.takeIf { checked.servers.size==1 }
                node.copy(enabled=before?.enabled ?: true,priority=before?.priority ?: 0)
            }
            binding.copy(servers=servers,pushed=false)
        }
        p.copy(sources=sources,lastNode=p.lastNode?.takeIf { last->sources.any { s->s.servers.any { it.id==last } } })
    }
    var result=copy(library=library.map { if(it.id==id)checked else it },profiles=next)
    if(material.fileRoutes.isNotEmpty()) for(profile in next.filter { p->p.sources.any { it.libraryId==id } })
        result=result.withLocalRules(profile,material.fileRoutes)
    return result
}

// Keep the local identity, routing prefixes, PSK and keepalive on a manual edit.
internal fun editedPeer(previous:String,fields:Map<String,String>,endpoint:String):String {
    val values=mapOf("Endpoint" to endpoint,"PublicKey" to fields.getValue("key"),
        "Address" to (fields.getValue("ip")+"/32"),"DNS" to fields.getValue("dns"))
    val seen=mutableSetOf<String>()
    val updated=previous.lineSequence().joinToString("\n") { line->
        val key=line.substringBefore('=').trim()
        val replacement=values[key]
        if(replacement==null || '=' !in line) line else {
            seen+=key
            "$key = $replacement"
        }
    }
    if(!seen.containsAll(values.keys))throw Problem("Для этого источника выбери новый файл WireGuard.")
    return updated
}
