package dev.hvpn

import java.util.UUID

internal fun identity(m:Material)=when {
    m.subscription.isNotEmpty()->"url" to m.subscription
    m.originalVless.isNotEmpty()->"link" to m.originalVless
    m.content.startsWith("vless://")->"link" to m.content
    m.format=="bypass"->"bypass" to ""
    m.format=="openvpn"->"openvpn" to (m.content+"\n"+m.fileRoutes.joinToString("\n"))
    else->m.format to m.content
}

// Validate a whole list in one engine call. Only retry line by line to locate
// bad input. The final material and descriptor always describe the same list.
internal fun parseKeySource(text:String,kind:String,skipInvalid:Boolean,parse:(Material)->Source):Pair<Material,Source> {
    if(text.length>MAX_KEY_CHARS)throw Problem("Список ключей слишком большой.")
    val lines=text.lineSequence().mapIndexedNotNull { i,s->
        s.trim().takeIf { it.isNotEmpty() }?.let { i+1 to it }
    }.take(MAX_KEY_LINES+1).toList()
    if(lines.size !in 1..MAX_KEY_LINES)throw Problem("Вставь от 1 до 100 ссылок, по одной на строку.")
    val expected=when(kind) {
        "vless"->"VLESS"
        "hysteria2"->"Hysteria2"
        else->throw Problem("Неизвестный тип ключа.")
    }
    fun checked(keys:List<String>):Pair<Material,Source> {
        val material=Material(keys.joinToString("\n"))
        val source=parse(material)
        if(source.servers.isEmpty() || source.servers.any { it.protocol!=expected })throw Problem("Нужны ключи $expected.")
        return material to source
    }
    fun valid(key:String)=key.length<=8192 && keyKind(key)==kind &&
        key.indexOf("://",key.indexOf("://")+3)<0 && key.substringBefore('#').none { it.isWhitespace() || it.isISOControl() }
    if(lines.all { valid(it.second) }) {
        try {
            return checked(lines.map {it.second})
        } catch(e:Problem) {
            if(lines.size==1)throw e
        }
    }
    val rejected=mutableListOf<Int>()
    val accepted=mutableListOf<String>()
    for((i,key) in lines) {
        val ok=valid(key) && try { checked(listOf(key));true } catch(_:Problem) { false }
        if(ok)accepted+=key else rejected+=i
    }
    if(rejected.isEmpty())throw Problem("Не удалось обработать список серверов.")
    if(!skipInvalid || accepted.isEmpty())throw Problem("Ничего не добавлено. Проверь строки "+rejected.joinToString()+".")
    return checked(accepted)
}

internal fun Snapshot.withLocalSource(parsed:Source,name:String,kind:String,material:Material,
                                      materials:Map<String,Material>):Snapshot {
    val title=name.trim()
    if(title.isEmpty() || title.length>80 || title.any { it.isISOControl() })
        throw Problem("Укажи название источника до 80 символов.")
    val matches=when(kind) {
        "openvpn"->parsed.family=="OpenVPN"
        "wireguard"->parsed.family=="WireGuard"
        "vless"->parsed.servers.all { it.protocol=="VLESS" }
        "hysteria2"->parsed.servers.all { it.protocol=="Hysteria2" }
        "static"->parsed.family=="Подписки"
        "ssh"->parsed.family=="SSH"
        "bypass"->parsed.family=="Напрямую"
        else->false
    }
    if(!matches || parsed.servers.isEmpty())throw Problem("Формат файла не соответствует типу источника.")
    val key=identity(material)
    if(library.any { materials[it.id]?.let(::identity)==key })throw Problem("Такая конфигурация уже есть в источниках.")
    val id="src-"+UUID.randomUUID()
    return copy(library=library+parsed.copy(id=id,libraryId=id,name=title))
}

// A repeated import must never replace a local name, snapshot or server
// policy. Bound rows are mapped to these same identities by withLibrary.
internal fun Snapshot.newSources(local:Snapshot,materials:Map<String,Material>):Snapshot {
    val existing=local.library.mapTo(mutableSetOf()) { identity(materials.getValue(it.id)) }
    return copy(library=library.filter { existing.add(identity(materials.getValue(it.id))) })
}

// Keep credentials in the encrypted store. Each profile gets a policy and a
// distinct binding ID, but all its server rows refer to one immutable payload.
internal fun Snapshot.withLibrary(materials:MutableMap<String,Material>):Snapshot {
    val index=library.associateBy { it.id }.toMutableMap()
    val identities=mutableMapOf<Pair<String,String>,String>()
    val remap=mutableMapOf<String,String>()
    for(s in library)materials[s.id]?.let { identities[identity(it)]=s.id }
    val merged=profiles.map { p->
        val bound=p.sources.map { s->
            val material=materials[s.id] ?: materials[s.libraryId] ?: throw Problem("Источник больше не доступен.")
            val key=identity(material)
            // An explicit library copy may share material with the original.
            val id=if(s.libraryId in index && materials[s.libraryId]?.let(::identity)==key)s.libraryId else identities.getOrPut(key) {
                if(s.libraryId.isNotBlank() && s.libraryId !in index) s.libraryId else "src-"+UUID.randomUUID()
            }
            if(s.libraryId.isNotEmpty())remap[s.libraryId]=id
            val reference=index[id]
            // When importing a second copy, prefer the existing snapshot.
            val rows=if(reference!=null && materials[id]!=material){
                val controls=s.servers.associateBy { it.id }
                reference.servers.map { n->
                    val old=controls[n.id]
                    n.copy(enabled=old?.enabled ?: true,priority=old?.priority ?: 0)
                }
            }else s.servers
            val canonical=materials.getOrPut(id){material}
            materials[s.id]=canonical
            if(reference==null)index[id]=s.copy(id=id,libraryId=id,enabled=true,filters=emptyList(),pushed=false,
                servers=rows.map { it.copy(priority=0,enabled=true,error=null,latency=null) })
            s.copy(libraryId=id,servers=rows)
        }
        p.copy(sources=bound,archive=p.archive.map { s->s.copy(libraryId=remap[s.libraryId] ?: s.libraryId) })
    }
    return copy(profiles=merged,library=index.values.map { item->
        val url=materials[item.id]?.subscription.orEmpty()
        item.copy(host=if(url.isEmpty()) "" else runCatching { java.net.URI(url).host }.getOrNull().orEmpty())
    })
}

// Library measurements are transient and never alter a profile's server policy.
internal fun Source.withMeasurements(results:Map<String,Int>)=copy(servers=servers.map { n->
    val ms=results[n.id] ?: return@map n
    n.copy(latency=ms.takeIf {it>=0},error=if(ms<0)"Нет ответа" else null)
})
