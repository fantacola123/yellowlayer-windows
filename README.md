# YellowLayer для Windows

Нативный VPN-клиент для Windows 10 и 11 x64. Пользователь вставляет ключ, полученный от владельца хоста YellowLayer. Посредник помогает клиенту и хосту обменяться адресами, после чего они устанавливают прямой туннель AmneziaWG. Интерфейс написан на C++ с использованием Win32, Dear ImGui и Direct3D 11.

**Автор оригинального YellowLayer — Émile Korol'ove (gdeiq).** Этот Windows-порт использует формат ключа, сигнализацию, криптографический код и параметры AmneziaWG из оригинала. Базовый коммит — `9fd0347`. История оригинала и его лицензия MIT сохранены. Репозиторий Windows-клиента ведёт **fantacola123**. [Оригинальный проект](https://github.com/gdeiq/yellowlayer) · [Исходная ревизия](https://github.com/gdeiq/yellowlayer/tree/9fd0347a08118b9d9bc908011ea19130d7690379) · [Лицензия](LICENSE)

## Запуск готового клиента

1. Скачайте [YellowLayer.exe для Windows x64](https://github.com/fantacola123/yellowlayer-windows/releases/latest/download/YellowLayer.exe).
2. Запустите `YellowLayer.exe` и разрешите повышение прав в диалоге Windows. Клиенту нужны права администратора для временной службы и виртуального сетевого адаптера.
3. Нажмите **Подключиться**, вставьте ключ от `yl host` и подтвердите подключение. Статус **Подключено** появляется после рукопожатия с хостом.
4. Для смены сервера откройте список профилей под глобусом. Если подключение прервалось, кнопка с иконкой терминала в правом верхнем углу открывает журнал диагностики.

В EXE встроены движок AmneziaWG, утилита `awg.exe` и Wintun. При запуске туннеля клиент извлекает эти компоненты. Библиотека выполнения MSVC подключена статически. Профили хранятся в `%LOCALAPPDATA%\YellowLayer\configs.json`, ключи защищены Windows DPAPI для текущего пользователя.

## Сборка из исходников

Понадобятся Windows x64, Git, Visual Studio или Visual Studio Build Tools с рабочей нагрузкой **Разработка классических приложений на C++**, компилятором MSVC x64 и Windows SDK. Установите CMake 3.21 или новее с генератором для вашей версии Visual Studio и [7-Zip](https://www.7-zip.org/). Подойдёт CMake из комплекта Visual Studio. Первый запуск скрипта скачивает официальный MSI AmneziaWG с GitHub.

В PowerShell выполните:

```powershell
git clone https://github.com/fantacola123/yellowlayer-windows.git
cd yellowlayer-windows
& .\windows\build.ps1
```

Скрипт сверяет SHA-256 дистрибутива и подписи Authenticode трёх компонентов, распаковывает MSI в `windows/build/vendor` и собирает конфигурацию Release для x64. Запуск результата:

```powershell
& .\windows\build\Release\YellowLayer.exe
```

## Что находится в репозитории

| Путь | Содержимое |
| --- | --- |
| [windows/](windows/) | Windows-клиент, ресурсы, скрипт сборки и документация по диагностике |
| [src/](src/), [nathole/](nathole/), [protocols/](protocols/), [platform/](platform/) | Код оригинального протокола и платформенные адаптации |
| [docs/UPSTREAM.md](docs/UPSTREAM.md) | Инструкции оригинала для Linux-хоста, посредника и CLI |
| [docs/design/](docs/design/) | Интерактивные концепты Windows и мобильного интерфейса. После клонирования откройте нужный HTML в браузере |
| [windows/distribution/licenses/](windows/distribution/licenses/) | Лицензии движка и драйвера, архив исходников распространяемой утилиты AmneziaWG Tools |

**Статус дизайна.** Глобус, профили, RU/EN и журнал доступны в нативной сборке. Правила разделения трафика по процессам, окнам и доменным зонам представлены в интерактивном концепте. Мобильный интерфейс также представлен макетом.

## Благодарности и лицензии

За туннель отвечают AmneziaWG и Wintun. Интерфейс использует Dear ImGui, Font Awesome Free и flag-icons. Геометрия суши основана на данных Natural Earth, локальная геолокация IPv4 — на DB-IP City Lite (CC BY 4.0). Подробности, версии, изменения данных и ссылки на исходники приведены в [документации Windows-клиента](windows/README.md#сторонние-компоненты). Глобус в браузерных макетах использует d3-array и d3-geo, их уведомления включены в [каталог дизайна](docs/design/).
