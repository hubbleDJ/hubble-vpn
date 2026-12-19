package dev.hvpn

internal enum class ImportAction(val title:String) {
    SKIP("Пропустить"), COPY("Создать копию"), REPLACE("Заменить")
}

internal data class ImportMatch(val target:String,val name:String,val default:ImportAction,val users:Int=0)
internal typealias Matches = Map<String,ImportMatch>
internal typealias Decisions = Map<String,ImportAction>

internal fun Profile.importIds()=(sources+archive).map { it.id }.toSet().ifEmpty { setOf(id) }

private fun Snapshot.privateSets()=profiles.flatMap { p->listOfNotNull(p.privateRoute,p.route.takeIf { p.direct }) }.toSet()

internal fun Snapshot.importRoots():Set<String> = items() - linkedSourceIds() -
    profiles.flatMap { listOfNotNull(it.route,it.privateRoute) }.toSet() - sets.geoCodes()

// Match only against data on this device. The archive converter allocates
// fresh IDs, so a foreign identifier can never designate a replacement.
internal fun Snapshot.matchesFor(other:Snapshot,local:Map<String,Material>,incoming:Map<String,Material>):Matches {
    val result=mutableMapOf<String,ImportMatch>()
    fun key(name:String)=name.trim().lowercase()
    val profilesByName=vpn.groupBy { key(it.name) }
    for(p in other.vpn) {
        val old=profilesByName[key(p.name)]?.singleOrNull() ?: continue
        result[p.id]=ImportMatch(old.id,old.name,ImportAction.COPY)
    }
    val storedByName=stored.groupBy { it.type to key(it.name) }
    for(p in other.stored) {
        val old=storedByName[p.type to key(p.name)]?.singleOrNull() ?: continue
        result[p.id]=ImportMatch(old.id,old.name,ImportAction.COPY)
    }
    val exact=library.groupBy { identity(local.getValue(it.id)) }
    val named=library.groupBy { it.family to key(it.name) }
    for(s in other.library) {
        val material=identity(incoming.getValue(s.id))
        val same=if(material.first=="bypass")emptyList() else exact[material].orEmpty()
        val byName=named[s.family to key(s.name)].orEmpty().filter {
            // Different Xray formats may share a display name.
            identity(local.getValue(it.id)).first==material.first
        }
        val old=same.singleOrNull() ?: byName.singleOrNull() ?: continue
        val changed=material.first in setOf("url","link") && old !in same
        result[s.id]=ImportMatch(old.id,old.name,if(changed)ImportAction.COPY else ImportAction.SKIP,
            vpn.count { p -> p.sources.any { it.libraryId==old.id } })
    }
    val own=privateSets()
    val rules=sets.filterNot { it.id in own }.groupBy { key(it.name) }
    val embedded=other.privateSets()
    for(r in other.sets) {
        if(r.id in embedded)continue
        val old=rules[key(r.name)]?.singleOrNull() ?: continue
        val same=Action.entries.all { old[it]==r[it] }
        result[r.id]=ImportMatch(old.id,old.name,if(same)ImportAction.SKIP else ImportAction.COPY,profiles.count { it.route==old.id })
    }
    return result
}

internal data class ImportSelection(val data:Snapshot,val actions:Decisions) {
    val ids get()=data.vpn.map {it.id}+data.library.map {it.id}+data.stored.map {it.id}+data.sets.map {it.id}
    val replacements get()=ids.filter { actions[it]==ImportAction.REPLACE }
    val sources get()=data.library.count { actions[it.id]!=ImportAction.SKIP }
    val rules get()=data.sets.count { actions[it.id]!=ImportAction.SKIP }
    val empty get()=data.profiles.isEmpty() && data.stored.isEmpty() && sources==0 && rules==0 &&
        data.network==null && !data.databases && data.geoNames.isEmpty()
}

internal fun Snapshot.pickImport(ids:Set<String>,decisions:Decisions):ImportSelection {
    val skip=decisions.filterValues { it==ImportAction.SKIP }.keys
    val excluded=vpn.filter { it.id in skip }.flatMap { it.importIds() }
    // A skipped dependency still provides its local ID, but must not pull in
    // geodata from the archived version of that rule set.
    val chosen=selected(ids-skip-excluded.toSet())
    val required=chosen.sets.filterNot { it.id in skip }.geoCodes()
    return ImportSelection(chosen.copy(geoNames=chosen.geoNames.filterKeys { it in ids || it in required }),decisions)
}

internal fun Snapshot.resolveImport(selection:ImportSelection,matches:Matches,local:Map<String,Material>,
                                    incoming:Map<String,Material>,sync:Boolean=false):Pair<Snapshot,Map<String,Material>> {
    val chosen=selection.data
    val actions=selection.actions
    if(selection.empty)throw Problem("Выбери данные для импорта.")
    if(actions.keys!=matches.keys)throw Problem("Открой архив заново.")
    val targets=selection.replacements.map { matches.getValue(it).target }
    if(targets.distinct().size!=targets.size)throw Problem("Для одной записи можно выбрать только одну замену.")
    val materials=local.toMutableMap()
    fun target(id:String)=matches[id]?.target?.takeIf { actions[id]!=ImportAction.COPY }
    val libraryById=library.associateBy { it.id }.toMutableMap()
    val names=library.map { it.name.trim().lowercase() }.toMutableSet()
    val replacements=mutableSetOf<String>()
    for(item in chosen.library) {
        if(actions[item.id]==ImportAction.SKIP)continue
        val old=target(item.id)
        val id=old ?: item.id
        if(old!=null)replacements+=id
        var name=item.name
        var n=1
        if(old==null)while(!names.add(name.trim().lowercase())) {
            name=item.name.take(63)+" · копия"+if(n==1)"" else " "+n
            n++
        }
        libraryById[id]=item.copy(id=id,libraryId=id,name=name)
        materials[id]=incoming.getValue(item.id)
    }
    fun bind(binding:Source,fromFile:Boolean):Source {
        val id=if(fromFile) target(binding.libraryId) ?: binding.libraryId else binding.libraryId
        if(!fromFile && id !in replacements)return binding
        val template=libraryById[id] ?: throw Problem("Связанный источник не найден.")
        val controls=binding.servers.associateBy { it.id }
        val servers=template.servers.map { node ->
            val old=controls[node.id]
            node.copy(enabled=old?.enabled ?: true,priority=old?.priority ?: 0,error=null,latency=null)
        }
        materials[binding.id]=materials.getValue(id)
        return binding.copy(libraryId=id,servers=servers,refreshable=template.refreshable,host=template.host)
    }

    val rules=sets.associateBy { it.id }.toMutableMap()
    val newRules=mutableListOf<Rules>()
    for(rule in chosen.sets) {
        val id=target(rule.id)
        if(id==null)newRules+=rule
        else if(actions[rule.id]==ImportAction.REPLACE)rules[id]=rule.copy(id=id)
    }
    val profilesById=vpn.associateBy { it.id }.toMutableMap()
    val unused=mutableSetOf<String>()
    val additions=mutableListOf<Profile>()
    for(p in chosen.vpn) {
        val id=target(p.id)
        val profile=p.copy(id=id ?: p.id,
            route=p.route?.let { target(it) ?: it },
            sources=p.sources.map { bind(it,true) },
            archive=p.archive.map { row->
                materials[row.id]=incoming.getValue(row.id)
                row.copy(libraryId=target(row.libraryId) ?: row.libraryId)
            })
        if(id==null)additions+=profile
        else {
            profilesById.getValue(id).privateRoute?.let { unused+=it }
            profilesById[id]=profile
        }
    }
    val existing=profiles.map { p ->
        if(p.direct)p else if(p.id in targets)profilesById.getValue(p.id)
        else p.copy(sources=p.sources.map { bind(it,false) })
    }
    for(p in existing+additions) { unused.remove(p.route);unused.remove(p.privateRoute) }
    val shelf=stored.associateBy { it.id }.toMutableMap()
    val extra=mutableListOf<Stored>()
    for(item in chosen.stored) {
        val id=target(item.id)
        materials[id ?: item.id]=incoming.getValue(item.id)
        val stored=item.copy(dependencies=item.dependencies?.map { key ->
            val old=key.substringAfter(':')
            key.substringBefore(':')+":"+(target(old) ?: old)
        }?.toSet())
        if(id==null)extra+=stored else shelf[id]=stored.copy(id=id)
    }
    val base=copy(profiles=existing,sets=rules.values.filterNot { it.id in unused },
        library=libraryById.values.toList(),stored=shelf.values.toList())
    val rest=chosen.copy(profiles=additions+chosen.profiles.filter { it.direct },
        sets=newRules,library=emptyList(),stored=extra)
    return base.merged(rest,sync) to materials
}
