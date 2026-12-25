package dev.hvpn

import org.json.JSONObject

// Never surface raw network errors, URLs or the native engine log.
internal fun rejectionReason(code:String)=when(code) {
    "context deadline exceeded" -> "Время ожидания истекло"
    "service_unavailable" -> "Не удалось подтвердить доступ к обязательному сервису через другой сервер."
    "session did not pass profile access checks" -> "Не прошла проверка сайтов профиля"
    "control TLS handshake failed" -> "Сбой контрольного TLS-соединения"
    "invalid or unsupported configuration" -> "Конфигурация несовместима"
    "engine unavailable or exited during startup" -> "Не удалось запустить Xray"
    "tunnel interface or scoped route unavailable" -> "Сетевой интерфейс недоступен"
    "session latency exceeded threshold during setup" -> "Задержка выше порога"
    "session lost" -> "Сеанс прерван"
    else -> "Нет соединения через сервер"
}

internal fun progressStage(progress:JSONObject)=when(progress.optString("Stage")){
    "saved" -> "Последний сервер"
    "archive" -> "Проверка резерва"
    "access" -> "Проверка доступа"
    "rejected" -> "Поиск сервера"
    else -> "Проверка серверов"
}

internal fun progressText(progress:JSONObject):String {
    val stage=progressStage(progress)
    val total=progress.optInt("Total")
    val rejected=progress.optInt("Checked")
    val reason=progress.optString("Reason")
    return if(reason.isEmpty()) stage else "$stage\nОтклонено $rejected из $total · ${rejectionReason(reason)}"
}
