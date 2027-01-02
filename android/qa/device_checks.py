"""Run against a disposable local emulator with the demoDebug APK installed."""
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from xml.etree import ElementTree

serial = os.environ.get("ANDROID_SERIAL", "")
if not re.fullmatch(r"emulator-\d+", serial):
    sys.exit("Select a disposable AVD using ANDROID_SERIAL")
out = Path("build/qa/interactions")
out.mkdir(parents=True, exist_ok=True)


def adb(*args):
    return subprocess.check_output(["adb", "-s", serial, *map(str, args)], timeout=30)


def shell(*args):
    return adb("shell", *args).decode().strip()


def layout(size, density):
    shell("wm", "size", size)
    shell("wm", "density", density)
    time.sleep(1)


def start(scenario=1, tv=False):
    shell("am", "start", "-S", "-W", "-n", "dev.hvpn.demo/dev.hvpn.MainActivity",
          "--ez", "tv", str(tv).lower(), "--ei", "scenario", scenario)
    time.sleep(.8)


def key(code):
    shell("input", "keyevent", code)
    time.sleep(.35)


def snap(name):
    (out / (name + ".png")).write_bytes(adb("exec-out", "screencap", "-p"))


def tree():
    xml = adb("exec-out", "uiautomator", "dump", "/dev/tty").decode()
    return ElementTree.fromstring(xml[xml.index("<?xml"):xml.index("</hierarchy>")+12])


def find(text, focused=False):
    nodes = tree().iter("node")
    for n in nodes:
        if focused and n.get("focused") != "true":
            continue
        labels = n.iter("node") if focused else (n,)
        if any(text in child.get(k, "") for child in labels for k in ("text", "content-desc")):
            return n
    snap("failure")
    raise AssertionError(("Missing" if not focused else "Focus missing", text))


def tap(text):
    node = find(text)
    x, y, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
    shell("input", "tap", (x+right)//2, (y+bottom)//2)
    time.sleep(.3)


def remote():
    layout("1920x1080", 320)
    start(tv=True)
    find("Раскрыть профиль AI", True)
    key(23)
    find("3 конфигурации", True)
    key(23)
    find("Открыть источник main", True)
    key(4)
    find("3 конфигурации", True)
    key(4)
    find("Раскрыть профиль AI", True)
    key(20)
    find("Раскрыть профиль Личный", True)
    print("OK remote home + configs + focus")
    start(4, True)
    find("Подробности Auto 4", True)
    key(23)
    find("Повторить пинг", True)
    key(23)
    time.sleep(.6)
    find("185 мс")
    key(4)
    find("Подробности Auto 4", True)
    print("OK remote retry + focus")
    start(16, True)
    key(22)
    find("45 %")
    start(16, True)
    find("45 %")
    key(21)
    key(20)
    key(21)
    find("47 px")
    key(22)
    print("OK settings persistence and D-pad")


def priority():
    layout("1080x2520", 436)
    start(6)

    def center(label):
        left, top, right, bottom = map(int, re.findall(r"\d+", find(label).get("bounds")))
        return (left + right) // 2, (top + bottom) // 2

    def check_order(*expected):
        time.sleep(.5)
        names = [node.get("text") for node in tree().iter("node")
                 if node.get("text") in (*expected, "Общий")]
        assert names == [*expected, "Общий"], names

    tap("Выше · AI")
    check_order("AI", "Рабочий", "Личный", "Белые списки")
    x, y = center("Перетащить AI")
    _, end = center("Перетащить Белые списки")
    shell("input", "swipe", x, y, x, end, 800)
    check_order("Рабочий", "Личный", "Белые списки", "AI")
    tap("Открыть AI")
    find("Приоритет · 4 из 4")
    tap("Выше")
    find("Приоритет · 3 из 4")
    tap("Ниже")
    find("Приоритет · 4 из 4")
    print("OK profile priority, drag, fixed direct profile and details")


def phone():
    layout("1080x2520", 436)
    start()
    tap("Раскрыть профиль AI")
    tap("3 конфигурации")
    tap("Маршрутизация")
    tap("Выбрать Блокировка AI")
    tap("Отмена")
    find("Набор правил")
    tap("Маршрутизация")
    find("Сейчас используется «AI»")
    tap("Выбрать Блокировка AI")
    tap("Применить")
    find("Блокировка AI")
    key(4)
    find("3 конфигурации")
    print("OK assignment cancel vs apply")
    start(6)
    tap("Открыть Личный")
    tap("Открыть 37 серверов")
    tap("Подробности Auto 4")
    tap("Повторить пинг")
    time.sleep(.6)
    find("185 мс")
    key(4)
    find("185 мс")
    key(4)
    tap("Иностранные")
    find("498 правил")
    print("OK personal + ping + route")
    start(10)
    tap("Открыть AI")
    tap("Редактировать правила")
    tap("Изменить domain_suffix:chatgpt.com")
    shell("input", "text", "x")
    layout("1968x2184", 384)
    find("chatgpt.comx")
    snap("resized-domain")
    layout("1080x2520", 436)
    find("chatgpt.comx")
    tap("Готово")
    tap("Каталог")
    tap("Добавить в правила")
    find("193")
    tap("Сохранить")
    find("195 правил")
    tap("Редактировать правила")
    tap("Россия")
    tap("Отмена")
    tap("Отменить правки")
    find("195 правил")
    print("OK draft + resize + catalog + save and discard")
    results()


def results():
    layout("1080x2520", 436)
    start(15)
    tap("Открыть профиль")
    find("Проверка доступа")
    start()
    tap("Проверить")
    tap("Ссылка, домен или IP")
    shell("input", "text", "chatgpt.com")
    key(4)
    tap("Проверить")
    find("требует подключения")
    tap("Закрыть")
    find("chatgpt.com")
    print("OK history and offline check")


def edge_cases():
    layout("1080x2520", 436)
    start()
    tap("Остановить")
    find("Маршрутизация выключена")
    snap("stopped")
    tap("Запустить")
    find("Маршрутизация активна")
    start(6)
    tap("Найти профиль")
    shell("input", "text", "notfound")
    find("Ничего не найдено")
    snap("empty")
    print("OK stopped and empty results")
    start(4)
    for _ in range(5):
        shell("input", "swipe", 400, 1900, 400, 570, 220)
        time.sleep(.45)
    find("Auto 37")
    tap("Подробности Auto 37")
    key(4)
    find("Auto 37")
    snap("last-server")
    print("OK server 37 and scroll position")
    start(12)
    shell("input", "text", "z")
    shell("wm", "user-rotation", "lock", 1)
    time.sleep(1.4)
    try:
        find("chatgpt.comz")
        snap("rotated")
    finally:
        shell("wm", "user-rotation", "free")
    print("OK rotation")
    start(6)
    tap("Добавить профиль")
    tap("Название")
    shell("input","text","LongProfileNameForTestingLayoutWithALotOfCharacters")
    key(4)
    tap("Сохранить")
    find("LongProfileName")
    snap("long")
    print("OK long profile")
    start(16)
    shell("input", "tap", 140, 1064)
    shell("input", "tap", 920, 1348)
    time.sleep(.5)
    snap("glass")
    tap("По умолчанию")
    find("44 %")
    find("48 px")
    print("OK appearance reset")


def wallpaper():
    """Check both the saved preference and the actual Android window flags."""
    def check_window(enabled):
        windows = shell("dumpsys", "window", "windows")
        current = next(block for block in re.split(r"Window #\d+ Window", windows)
                       if "dev.hvpn.demo/dev.hvpn.MainActivity}" in block.splitlines()[0])
        flags = next(line for line in current.splitlines() if "fl=" in line)
        assert ("SHOW_WALLPAPER" in flags) == enabled, flags
        if not enabled:
            assert "BLUR_BEHIND" not in flags, flags

    layout("1080x2520", 420)
    start(16)
    tap("По умолчанию")
    check_window(False)
    tap("Системные обои")
    check_window(True)
    snap("system-wallpaper")
    start(16)
    find("Системные обои")
    check_window(True)
    layout("1968x2184", 384)
    find("Системные обои")
    check_window(True)
    snap("system-wallpaper-wide")
    tap("Системные обои")
    check_window(False)
    layout("1920x1080", 320)
    start(16, True)
    key(19)
    find("Системные обои", True)
    key(23)
    check_window(True)
    snap("system-wallpaper-tv")
    layout("1080x2520", 420)
    start(16)
    tap("По умолчанию")
    find("44 %")
    find("48 px")
    check_window(False)
    print("OK system wallpaper, persistence, resize, D-pad and reset")


if __name__ == "__main__":
    {"remote": remote, "phone": phone, "priority": priority, "results": results, "edge": edge_cases,
     "wallpaper": wallpaper}[sys.argv[1]]()
