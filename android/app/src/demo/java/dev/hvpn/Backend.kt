package dev.hvpn

import kotlinx.coroutines.delay
import java.time.LocalTime
import java.time.format.DateTimeFormatter

class Backend : Client {
    override val demo = true
    override fun initial(): Snapshot {
        val domains = listOf("openai.com", "chatgpt.com", "chatgpt.site", "chat.com", "oaistatic.com",
            "oaiusercontent.com", "oaistatsig.com")
        fun rows(n: Int, names: List<String>) = List(n) { "domain_suffix:" + (names.getOrNull(it) ?: "site-$it.example") }
        val ignore = listOf("geoip:ru", "geosite:category-ru")
        val sets = listOf(
            Rules("ai", "AI", R.drawable.i_cpu, mapOf(Action.VIA to rows(192, domains), Action.IGNORE to ignore)),
            Rules("block", "Блокировка AI", R.drawable.i_shieldban, mapOf(Action.BLOCK to rows(192, domains))),
            Rules("foreign", "Иностранные", R.drawable.i_earth, mapOf(Action.VIA to
                rows(496, listOf("telegram.org", "telegram.me", "telegram.dog", "telegram.space")), Action.IGNORE to ignore))
        )
        val latency = listOf(310,147,158,0,2810,1200,1017)
        val nodes = List(37) { i ->
            Server(if (i == 0) "Auto" else "Auto ${i+1}", if (i == 3) null else latency.getOrElse(i) { 170+i*21 },
                if (i == 3) "Сервер не прошёл проверку через Xray." else null, i < 34,
                parameters = mapOf("type" to "grpc", "security" to "reality"))
        }
        val ai = listOf("main","reserve 1","reserve 2").mapIndexed { i, name ->
            Source(name, listOf(Server("AI", listOf(1721,757,911)[i], parameters =
                mapOf("concurrency" to "4", "x-durev-type" to "WARP_COMMON", "x-durev-prio" to "0"))))
        }
        val personal = listOf("main","reserve 1","reserve 2").map { Source(it,nodes) } +
            Source("BlackTemple", List(4) { Server("Node ${it+1}",430+it) })
        return Snapshot(listOf(
            Profile("work","Рабочий",R.drawable.i_briefcasebusiness,"OpenVPN",
                sources=listOf(Source("dc",listOf(Server("dc",null,protocol="OpenVPN")))), customCount=157),
            Profile("ai","AI",R.drawable.i_cpu,connected=true,latency=750,route="ai",sources=ai,archive=ai,
                server="AI",maskedIp="38.244.•••.••",duration="00:02:05",received="2,4 МБ",sent="1,4 МБ"),
            Profile("personal","Личный",R.drawable.i_shieldcheck,connected=true,latency=158,route="foreign",
                sources=personal,server="Auto 3",maskedIp="192.0.•••.••",duration="00:01:02",received="552 КБ",sent="12 КБ"),
            Profile("allow","Белые списки",R.drawable.i_shield,sources=ai.take(2),customCount=192),
            Profile("general","Общий",R.drawable.i_globe,"Напрямую",true,50,customCount=2)
        ),sets,List(9) { Event("ai","10:${26-it*2}:12","Пинг профиля","Нет ответивших серверов",true) },true)
    }

    override suspend fun perform(state: Snapshot, request: Request): Reply {
        delay(380)
        return when (request.command) {
            Command.ROUTING -> state.let { s ->
                val starts=s.routingStarts()
                Reply(s.copy(running=!s.running,profiles=s.profiles.map {
                    it.copy(connected=!s.running && (it.direct || it.id in starts),latency=null)
                }))
            }
            Command.CHECK -> Reply(state,error="Проверка маршрута требует подключения к движку Hvpn.")
            else -> profileCommand(state, request)
        }
    }

    private fun profileCommand(state: Snapshot, r: Request): Reply {
        val p = state.profiles.first { it.id == r.profile }
        val name = when (r.command) {
            Command.PING -> "Пинг профиля"
            Command.REFRESH -> "Обновление"
            Command.DISCONNECT -> "Отключение"
            else -> "Подключение"
        }
        val enabled = p.sources.filter { it.enabled }.flatMap { it.servers }.filter { it.enabled }
        val selected=r.source?.let { p.sources[it] }
        val error = when {
            r.command==Command.PING && (selected?.enabled==false ||
                r.server!=null && selected?.servers?.get(r.server)?.enabled==false) -> "Проверка отключена"
            enabled.isEmpty() && !p.direct && r.command !in listOf(Command.DISCONNECT,Command.REFRESH) ->
                "Нет включённых серверов"
            r.command in listOf(Command.CONNECT,Command.RECONNECT) && enabled.none {it.error==null} ->
                "Нет ответивших серверов"
            else -> null
        }
        val next = when {
            error != null -> p
            r.command == Command.DISCONNECT -> p.copy(connected=false,latency=null)
            r.command == Command.PING -> p.copy(sources=p.sources.mapIndexed { i, source ->
                if (r.source != null && r.source != i || !source.enabled) source else
                    source.copy(servers=source.servers.mapIndexed { j, server ->
                        if (server.enabled && (r.server == null || r.server == j))
                            server.copy(latency=182+j,error=null) else server
                    })
            })
            r.command == Command.REFRESH -> p.copy(archive=p.sources)
            else -> {
                val node = enabled.filter { it.error == null }.sortedWith(compareByDescending<Server> { it.priority }
                    .thenBy { it.latency ?: Int.MAX_VALUE }).firstOrNull()
                p.copy(connected=true,latency=node?.latency ?: 250,server=node?.name ?: p.name,duration="00:00:00")
            }
        }
        val event = Event(p.id,LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")),name,
            error ?: "Выполнено в деморежиме",error != null)
        return Reply(state.copy(profiles=state.profiles.map { if (it.id == p.id) next else if(it.direct && next.connected) it.copy(connected=true) else it },
            running=state.running || next.connected,events=listOf(event)+state.events),error=error)
    }
}

fun createClient(application:android.app.Application):Client = Backend()
