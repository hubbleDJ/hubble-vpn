# Выпуск Hubble VPN

Клиенты получают [манифест последнего стабильного релиза](https://github.com/hubbleDJ/hubble-vpn/releases/latest/download/hvpn-update.txt). В первой строке указаны формат, версия, номер сборки, размер и SHA-256 каждого пакета в порядке macOS, Android. Поля разделены символом `|`. Вторая строка содержит подпись первой без перевода строки (ECDSA P-256, SHA-256, DER в Base64). Клиенты проверяют её открытым ключом из `channel.properties`, сравнивают номер сборки с установленным и получают файл строго из тега этой версии. Перед передачей системному установщику сверяются размер и хеш. Android дополнительно проверяет имя пакета, версию и сертификат.

## Подготовка на Mac

1. Увеличьте и `version` (три числа через точку), и `build` в [channel.properties](channel.properties). Не меняйте ключ для очередного релиза. Новые сборки должны получать новые теги.
2. Соберите приложения по инструкциям для [macOS](../macos/README.md) и [Android](../android/README.md). На машине выпуска требуются JDK 17, Android SDK, OpenSSL, исходный ключ подписи APK и отдельный закрытый ключ манифеста вне рабочего дерева. Не добавляйте их в Git, APK и PKG.
3. Проверьте APK поверх предыдущей версии в тестовом окружении. Для обновления первых локальных APK нужен прежний сертификат. Флаг `-PhvpnLocalSigning` выбирает исходное локальное хранилище Android для release-сборки с отключённой отладкой. На другой машине оно даст другую подпись.
4. Запустите подготовку из корня проекта. Скрипт проверяет локальные сборки, создаёт три файла в `dist/v<версия>/` и ничего не публикует.

```sh
sh macos/scripts/build.sh
(cd android && ./gradlew :app:assembleLiveRelease -PhvpnLocalSigning :app:testLiveDebugUnitTest)
python3 -B release/prepare.py
```

5. Для публикации создайте GitHub Release в `hubbleDJ/hubble-vpn` с тегом `v<версия>` на проверенном коммите. Сначала прикрепите все три файла к черновику, затем опубликуйте его как Latest. Имена файлов менять нельзя. Универсальный APK для ARMv7 и ARM64 сохраняет имя `Hubble-VPN-Android-arm64.apk` для обновления уже установленных клиентов. Перед подписанием скрипт проверяет наличие обоих движков, архитектуру ELF и совпадение состава нативных библиотек для обеих платформ.

Не включайте в релиз хранилища профилей, экспортированные архивы, локальные журналы или образы эмулятора. Для проверки готового релиза на Mac скомпилируйте `macos/Tests/UpdateCheck.swift` вместе с `macos/App/Updates.swift` и передайте путь к каталогу подготовленной версии и флаг `--online`. Тест не запускает установку.

## Каталог проверок

Каталог обновляется независимо от версии приложения. В `internal/sitecheck/services.json` увеличь `revision`, сохрани прежние идентификаторы сервисов и задай разрешённые домены. Каталог содержит только данные. Произвольные сценарии и код в нём не поддерживаются.

Запусти `python3 -B release/sign-services.py` на машине с ключом релизов, затем `go test ./internal/sitecheck`. Скрипт создаёт публичный `internal/sitecheck/services.signed.json`. Обновление станет доступно клиентам после публикации обоих файлов в ветке `main`. При ошибке загрузки или проверки подписи клиент сохраняет предыдущую версию.

## Проверка докачки

Тест macOS имитирует обрыв загрузки подписанного PKG, повторный запуск, ответы HTTP 200, 206 и 416 и повреждение файла. Флаг `--online` дополнительно проверяет докачку последнего мегабайта опубликованного пакета с GitHub. Тест использует временный каталог и не открывает установщик.

```sh
xcrun swiftc -swift-version 5 -parse-as-library macos/App/Updates.swift macos/Tests/ResumeCheck.swift -o build/ResumeCheck
build/ResumeCheck dist/v0.4.10 --online
(cd android && ./gradlew :app:testLiveDebugUnitTest --tests dev.hvpn.UpdateDownloadTest)
```

## Сторонние компоненты

- macOS использует [Xray-core](https://github.com/XTLS/Xray-core) и OpenVPN с OpenSSL из [Tunnelblick](https://github.com/Tunnelblick/Tunnelblick). Точные версии перечислены в [описании сборки](../macos/README.md), контрольные суммы — в [скрипте](../macos/scripts/build.sh).
- Сборка OpenVPN и Mbed TLS для Android с указанием исходных архивов и их контрольных сумм описана в [build-openvpn.sh](../android/native/build-openvpn.sh).
- [Лицензии сетевых компонентов](../android/app/src/live/assets/licenses/) и [лицензии шрифтов и значков](../android/app/src/main/assets/licenses/). Списки зависимостей приведены в [go.mod](../go.mod), [android/engine/go.mod](../android/engine/go.mod) и [build.gradle](../android/app/build.gradle).
