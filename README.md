# Network Collector

Сборщик выполняет только команды `show` через `tsh ssh` и сохраняет исходные ответы оборудования. Конфигурация устройств не изменяется.

## Требования

- Python 3.9 или новее;
- установленный клиент Teleport `tsh` совместимой с сервером версии;
- DNS/Teleport-имена устройств из локального `devices.csv` должны быть доступны через соответствующий кластер;
- права Teleport на SSH-доступ к оборудованию.

## Настройка

В репозитории находятся только обезличенные примеры, имена которых заканчиваются на `.examole`. Создайте из них локальные рабочие файлы:

```bash
cp sites.csv.examole sites.csv
cp devices.csv.examole devices.csv
cp commands.json.examole commands.json
```

Файлы `sites.csv`, `devices.csv` и `commands.json` исключены из Git. Заполните их настоящими данными только в локальной рабочей копии.

Адреса и логины можно передавать через переменные окружения, чтобы не хранить их даже в локальном `sites.csv`:

```bash
export TELEPORT_PROXY_SITE_A='teleport-site-a.example.net'
export TELEPORT_PROXY_SITE_B='teleport-site-b.example.net'
export TELEPORT_USER='your-teleport-user'
export NETWORK_LOGIN='your-switch-login'
```

Пароли, токены и приватные ключи в CSV не добавляются.

Если несколько площадок находятся в одном Teleport proxy, укажите один proxy и заполните столбец `cluster`. Если имя узла в Teleport отличается от hostname коммутатора, исправьте `host` в `devices.csv`.

## Запуск

Проверка конфигурации:

```bash
python3 collect_network.py validate
```

Вход на настроенные Teleport proxy:

```bash
python3 collect_network.py login
```

Пробный сбор основных данных с одного устройства:

```bash
python3 collect_network.py collect --level core --host core-switch-01.example.net --workers 1
```

Сбор основных данных с площадки:

```bash
python3 collect_network.py collect --level core --site SITE-A --workers 2
```

Полный сбор со всех устройств:

```bash
python3 collect_network.py collect --level full --workers 4
```

Результаты создаются в `./network-collection/YYYYMMDD-HHMMSS/`:

- `<site>/<host>/transcript.txt` — полный вывод команд;
- `<site>/<host>/metadata.json` — коды завершения и контрольная сумма;
- `summary.csv` и `summary.json` — сводка по запуску;
- `run-config.json` — параметры запуска.

Сбор продолжается при ошибке отдельной команды или устройства. Необязательные vendor-specific команды помечены в `commands.json` как `optional`: неподдерживаемый вариант будет отражён в метаданных, но не сделает весь сбор неуспешным. Итоговый код возврата `1` означает, что хотя бы на одном устройстве не выполнилась обязательная команда; все доступные результаты при этом сохраняются.

## Набор данных

Уровень `core` собирает:

- версию и время устройства;
- LLDP neighbors и LLDP neighbors detail;
- состояние и описание интерфейсов, счётчики ошибок;
- Port-Channel/LACP;
- vPC/MLAG и peer-link;
- STP, VLAN, SVI и маршруты.

Уровень `full` дополнительно собирает running-config, полные счётчики, оптику, ARP/MAC, NTP, журнал, environment и inventory.

Команды находятся в `commands.json`. Если конкретная версия ПО использует другое написание команды, исправьте профиль после пробного запуска на одном устройстве. Не добавляйте команды изменения конфигурации.

## Защита репозитория

Настоящие конфигурационные файлы и результаты сборов не должны попадать в GitHub. В проекте предусмотрены три уровня защиты:

1. `.gitignore` исключает рабочие конфигурации и каталог `network-collection/`;
2. pre-commit hook блокирует добавление конфигураций устройств и собранных transcript-файлов;
3. GitHub Actions повторяет ту же проверку при push и pull request.

Один раз включите проектный hook после `git init` или клонирования:

```bash
git config core.hooksPath .githooks
```

Проверку можно запустить вручную:

```bash
python3 tools/check_repository_safety.py
```

Не используйте `git add -f` для обхода `.gitignore`. Если конфиденциальный файл был когда-либо закоммичен, простого удаления недостаточно: требуется очистка истории и смена затронутых учётных данных.

## Практические ограничения

Скрипт использует SSH exec без псевдотерминала, поэтому постраничный вывод обычно отключён автоматически. Если конкретное оборудование разрешает только интерактивный CLI, `transcript.txt` покажет ошибку SSH exec — для него потребуется отдельный интерактивный профиль.

Полный вывод может содержать IP-адреса, MAC-адреса, имена пользователей в running-config и служебные журналы. Храните каталог результатов как конфиденциальный материал и передавайте его только по защищённым каналам.
