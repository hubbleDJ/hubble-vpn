package dev.hvpn

internal val Profile.inUse get()=connected || retrying || failed

internal val Snapshot.automatic get()=profiles.filter { it.autoConnect }
internal val Snapshot.autoActive get()=automatic.any { it.inUse && !it.direct } ||
    (automatic.any { it.direct } && running && vpn.none { it.inUse })

// Use explicit desired states. A delayed or repeated widget tap must never invert a newer state.
internal fun Snapshot.autoRequests(enable:Boolean):List<Request> = automatic
    .filterNot { it.direct }
    .filter { if(enable) !it.connected && !it.retrying && !it.needsAuth && it.sources.isNotEmpty() else it.inUse }
    .map { Request(if(enable) Command.CONNECT else Command.DISCONNECT,it.id) }

internal fun Snapshot.canStopAutoRouting(startedByAuto:Boolean)=running &&
    (startedByAuto || automatic.any { it.direct }) && vpn.none { it.inUse }
