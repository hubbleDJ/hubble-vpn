package dev.hvpn

internal data class SyncPlan(val mode:String="off",val ids:Set<String> = emptySet(),
    val protectedIds:Set<String> = emptySet(),val databases:Boolean=false) {
    val publishing get()=mode in setOf("all","except","only")
}

internal data class SyncRow(val id:String,val name:String,val group:String,val needs:Set<String> = emptySet())

internal fun Snapshot.syncRows():List<SyncRow> = buildList {
    profiles.filter { !it.direct || it.hasDirectSettings }.forEach { p ->
        val needs=buildSet {
            for(s in p.sources) if(s.libraryId.isNotBlank())add("s:"+s.libraryId)
            listOfNotNull(p.route,p.privateRoute).forEach { add("r:"+it) }
        }
        add(SyncRow("p:"+p.id,p.name,"Профили",needs))
    }
    library.forEach { add(SyncRow("s:"+it.id,it.name,"Источники")) }
    sets.forEach { r ->
        val geo=listOf(r).geoCodes().intersect(geoNames.keys)
        add(SyncRow("r:"+r.id,r.name,"Маршрутизация",geo.map { "g:"+it }.toSet()))
    }
    geoNames.forEach { (key,name)-> add(SyncRow("g:"+key,name,"Геонаборы")) }
    val portable=map { it.id }.filter { it.startsWith("s:") || it.startsWith("r:") }.toSet()
    stored.forEach {
        // Old encrypted catalogs have no record of which hidden bindings
        // used each source. Do not treat those sources as unrelated.
        val needs=it.dependencies?.intersect(portable) ?: portable
        add(SyncRow("x:"+it.id,it.name,"Сохранённые оригиналы",needs))
    }
    if(network!=null)add(SyncRow(SETTINGS_ID,"Настройки сети","Прочее"))
}

internal fun List<SyncRow>.dependencies(ids:Set<String>):Set<String> {
    val graph=associate { it.id to it.needs }
    val chosen=ids.toMutableSet()
    val queue=ArrayDeque(ids)
    while(queue.isNotEmpty()) for(k in graph[queue.removeFirst()].orEmpty()) {
        if(chosen.add(k))queue.addLast(k)
    }
    return chosen
}

internal fun Snapshot.syncSelection(plan:SyncPlan):Snapshot {
    val rows=syncRows()
    val all=rows.map { it.id }.toSet()
    val linked=rows.flatMap { it.needs }.toSet()
    if(!all.containsAll(linked))throw Problem("Проверь связи источников и правил.")
    val roots=when(plan.mode) {
        "all" -> all-linked
        "only" -> all.intersect(plan.ids)
        "except" -> {
            if(plan.ids.isEmpty() || !all.containsAll(plan.ids))throw Problem("Проверь исключения синхронизации.")
            // Opaque fallback archives can contain a complete excluded configuration.
            (all-linked-plan.ids-plan.protectedIds).filterNot { it.startsWith("x:") }.toSet()
        }
        else -> throw Problem("Отправка выключена.")
    }
    val chosen=if(plan.mode=="only")roots else rows.dependencies(roots)
    val ids=buildSet {
        for(p in profiles)if("p:"+p.id in chosen)addAll(p.importIds())
        for(k in chosen)if(!k.startsWith("p:"))add(k.substringAfter(':'))
        if(plan.databases && databases)add(DATABASES_ID)
    }
    return selected(ids).also { if(it.items().isEmpty())throw Problem("Нет данных для отправки.") }
}
