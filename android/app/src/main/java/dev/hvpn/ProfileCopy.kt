package dev.hvpn

import java.util.UUID

private fun String.limitedName(length: Int) = take(length).trimEnd { it.isHighSurrogate() }.trimEnd()

internal fun copyName(base: String, used: Collection<String>, suffix: String = " · копия"): String {
    var index = 1
    while (true) {
        val ending = if (index == 1) suffix else "$suffix $index"
        val candidate = base.limitedName(80 - ending.length) + ending
        if (used.none { it.equals(candidate, ignoreCase = true) }) return candidate
        index++
    }
}

internal fun Snapshot.copyError(id: String, name: String): String? = when {
    vpn.none { it.id == id } -> "Выбери профиль подключения."
    name.isBlank() || name.length > 80 || name.any { it.isISOControl() } -> "Укажи название от 1 до 80 символов."
    profiles.any { it.name.trim().equals(name.trim(), ignoreCase = true) } -> "Профиль с таким названием уже есть."
    else -> null
}

// Only identifiers cross the UI boundary. The live client resolves the original
// source material while it holds the same lock used to save the private catalog.
internal data class ProfileCopy(val next: Snapshot, val sourceOrigins: Map<String, String>)

internal fun Snapshot.duplicateProfile(id: String, newId: String, name: String): ProfileCopy {
    require(copyError(id, name) == null && newId.isNotBlank() && profiles.none { it.id == newId })
    val index = profiles.indexOfFirst { it.id == id }
    val original = profiles[index]
    val origins = mutableMapOf<String, String>()
    fun duplicate(source: Source): Source {
        val sourceId = UUID.randomUUID().toString()
        origins[sourceId] = source.id
        // Node IDs identify the server parsed from the source content.
        return source.copy(id = sourceId, servers = source.servers.map {
            it.copy(latency = null, error = null, parameters = it.parameters.toMap())
        })
    }
    val rules = original.route?.let { routeId ->
        val current = sets.first { it.id == routeId }
        current.copy(
            id = UUID.randomUUID().toString(),
            name = copyName(name.trim(), sets.map { it.name }, suffix = ""),
            entries = current.entries.mapValues { it.value.toList() }
        )
    }
    val draft = original.privateRoute?.takeIf { it != original.route }?.let { id ->
        sets.first { it.id == id }.copy(id = UUID.randomUUID().toString(), name = name.trim()+" · свои")
    }
    val clone = Profile(
        newId, name.trim(), original.icon, original.type, route = rules?.id, privateRoute = draft?.id ?: rules?.id,
        sources = original.sources.map(::duplicate), archive = original.archive.map(::duplicate),
        description=original.description, protocolPolicy=original.protocolPolicy, customCount = original.customCount, all = original.all, checks=original.checks, username=original.username, otp=original.otp
    )
    val next = copy(
        profiles = profiles.toMutableList().apply { add(index + 1, clone) },
        sets = sets + listOfNotNull(rules,draft)
    )
    return ProfileCopy(next, origins)
}
