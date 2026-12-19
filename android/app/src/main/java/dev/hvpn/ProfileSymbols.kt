package dev.hvpn

// Stable archive names are shared with the macOS picker.
internal data class ProfileSymbol(val key:String,val name:String,val icon:Int)
internal val profileSymbols=listOf(
    ProfileSymbol("home","Дом",R.drawable.profile_home),
    ProfileSymbol("briefcase","Работа",R.drawable.profile_briefcase),
    ProfileSymbol("person","Личный",R.drawable.profile_person),
    ProfileSymbol("family","Семья",R.drawable.profile_family),
    ProfileSymbol("shield","Защита",R.drawable.profile_shield),
    ProfileSymbol("lock","Замок",R.drawable.profile_lock),
    ProfileSymbol("key","Ключ",R.drawable.profile_key),
    ProfileSymbol("globe","Интернет",R.drawable.profile_globe),
    ProfileSymbol("wifi","Wi-Fi",R.drawable.profile_wifi),
    ProfileSymbol("cloud","Облако",R.drawable.profile_cloud),
    ProfileSymbol("server","Сервер",R.drawable.profile_server),
    ProfileSymbol("desktop","Компьютер",R.drawable.profile_desktop),
    ProfileSymbol("phone","Телефон",R.drawable.profile_phone),
    ProfileSymbol("terminal","Терминал",R.drawable.profile_terminal),
    ProfileSymbol("cpu","Процессор",R.drawable.profile_cpu),
    ProfileSymbol("sparkles","ИИ",R.drawable.profile_sparkles),
    ProfileSymbol("game","Игры",R.drawable.profile_game),
    ProfileSymbol("video","Видео",R.drawable.profile_video),
    ProfileSymbol("music","Музыка",R.drawable.profile_music),
    ProfileSymbol("chat","Чаты",R.drawable.profile_chat),
    ProfileSymbol("book","Книги",R.drawable.profile_book),
    ProfileSymbol("code","Разработка",R.drawable.profile_code),
    ProfileSymbol("plane","Путешествия",R.drawable.profile_plane),
    ProfileSymbol("pin","Место",R.drawable.profile_pin),
    ProfileSymbol("compass","Компас",R.drawable.profile_compass),
    ProfileSymbol("bolt","Молния",R.drawable.profile_bolt),
    ProfileSymbol("star","Избранное",R.drawable.profile_star),
    ProfileSymbol("heart","Сердце",R.drawable.profile_heart),
    ProfileSymbol("moon","Ночь",R.drawable.profile_moon),
    ProfileSymbol("leaf","Лист",R.drawable.profile_leaf),
)
internal fun profileIcon(key:String,direct:Boolean=false)=profileSymbols.find { it.key==key }?.icon
    ?: if(direct) R.drawable.i_globe else R.drawable.i_shield
internal val Profile.iconKey get()=profileSymbols.find {it.icon==icon}?.key.orEmpty()
internal val Profile.hasDirectSettings get()=route!=null || checks.isNotEmpty() || autoConnect || iconKey.isNotEmpty()
