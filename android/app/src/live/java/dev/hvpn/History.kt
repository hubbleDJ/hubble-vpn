package dev.hvpn

import org.json.JSONObject
import java.time.*
import java.time.format.DateTimeFormatter

private val stamp=DateTimeFormatter.ofPattern("dd.MM HH:mm:ss")
internal fun JSONObject.checkText():String {
    val result=optString("Note").ifBlank { when(optString("Reason")) {
        "timeout" -> "Время ожидания истекло"
        "network" -> "Нет ответа"
        "dns" -> "Ошибка DNS"
        "tls" -> "Ошибка TLS"
        "certificate" -> "Сертификат TLS не прошёл проверку"
        "refused" -> "Соединение отклонено"
        "lost" -> "Сеанс прерван"
        "blocked" -> "Соединение заблокировано"
        "unreachable" -> "Сеть недоступна"
        "cancelled" -> "Проверка отменена"
        "invalid" -> "Неверный адрес"
        else -> "HTTP ${optInt("Status")}"
    }
    }
    return listOf(optString("Host"),result,optInt("Millis").ms()).filter { it.isNotEmpty() }.joinToString(" · ")
}

internal fun JSONObject.failureText()=optJSONObject("Site")?.checkText() ?: rejectionReason(optString("Reason"))

internal fun Profile.measurements(reply:JSONObject, observations:List<JSONObject>):List<Event> {
    if(observations.isEmpty() && reply.optString("RejectedProfile")!=id && reply.optString("PingProfile")!=id)return emptyList()
    val nodes=(sources+archive).flatMap {it.servers}.distinctBy {it.id}.mapIndexed { i,n -> n.id to i+1 }.toMap()
    fun label(key:String)=if(direct) "Напрямую" else nodes[key]?.let { "Сервер №$it" } ?: "Сервер"
    fun event(title:String,detail:String,failed:Boolean,at:Long=0):Event {
        val time=if(at>0) LocalDateTime.ofInstant(Instant.ofEpochMilli(at),ZoneId.systemDefault()) else LocalDateTime.now()
        return Event(id,time.format(stamp),title,detail,failed,measurement=true)
    }
    return buildList {
        for(row in observations.asReversed()) {
            val failed=row.optString("Reason").isNotEmpty()
            val node=row.optString("Node")
            if(!direct && node !in nodes)continue
            add(event(label(node),if(failed)row.failureText() else row.optInt("Millis").ms(),failed,row.optLong("At")))
        }
        if(reply.optString("RejectedProfile")==id) {
            for(row in reply.list("Rejected").asReversed()) {
                val key=row.optString("ID")
                if(key in nodes) add(event(label(key)+" отклонён",row.failureText(),true))
            }
        }
        val ping=reply.optJSONObject("Ping")
        if(ping!=null && reply.optString("PingProfile")==id) {
            for(key in ping.keys()) {
                val ms=ping.optInt(key,-1)
                add(event(label(key),if(ms<0)"Проверка не прошла" else ms.ms(),ms<0))
            }
        }
    }
}
