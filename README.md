# VM Collector

Безопасный read-only коллектор сведений из Linux- и Windows-ВМ через Teleport или обычный SSH.

Коллектор получает:

- версию и параметры ОС, CPU, память, диски и файловые системы;
- интерфейсы, адреса, маршруты и DNS;
- службы, открытые TCP/UDP-порты и активные внешние соединения;
- локальный firewall: nftables, iptables, firewalld, UFW или Windows Firewall;
- признаки агентов backup, monitoring, EDR и антивируса;
- локальные учётные записи, привилегированные группы и признаки интеграции с доменом;
- только метаданные сертификатов: subject, issuer, serial/thumbprint и сроки действия;
- контейнеры, планировщики, установленные пакеты и внешние зависимости на полном уровне.

Коллектор не читает хеши паролей, приватные ключи, переменные окружения, содержимое keytab, аргументы процессов или секреты конфигураций. Команды с изменением состояния и чтением известных хранилищ секретов блокируются при проверке конфигурации.

## Подготовка

Требуются Python 3.9+, `tsh` для Teleport, `ssh` для прямого подключения и `age` для защищённого архива.

```bash
cd /Users/USER/work/vm-collector

cp config/sites.csv.exampl config/sites.csv
cp config/hosts.csv.exampl config/hosts.csv
cp config/commands.json.exampl config/commands.json
cp config/security.json.exampl config/security.json

chmod 700 config
chmod 600 config/sites.csv config/hosts.csv config/commands.json config/security.json
```

Заполните локальные файлы. Секреты в конфигурации не требуются: аутентификацией управляют действующие профили Teleport или SSH.

`hosts.csv` связывает ВМ с организацией, информационной системой, средой и профилем команд. Поле `resource` позволяет указать UUID либо уникальную метку ресурса Teleport, если имя ресурса не совпадает с hostname.

Для Windows требуется OpenSSH-доступ и PowerShell как удалённая командная оболочка. Если сервер использует другую оболочку, настройте безопасный `command_prefix` локально и сначала проверьте одну тестовую ВМ.

## Шифрование результатов

Создайте отдельную пару ключей `age` и сохраните закрытый ключ с правами 0600. В `security.json` укажите публичного получателя и путь к закрытому ключу через переменную `VM_COLLECTOR_AGE_IDENTITY`. Закрытый ключ нужен только для проверки архива до удаления открытого каталога.

```bash
export VM_COLLECTOR_AGE_IDENTITY='/secure/path/vm-collector-age-key.txt'
```

Коллектор устанавливает `umask 077`, права 0700 для каталогов и 0600 для файлов. По умолчанию результат маскируется, упаковывается в `tar.gz`, шифруется `age`, проверяется расшифрованием и только затем открытый каталог удаляется.

## Проверка и запуск

```bash
python3 vm_collector.py validate
python3 vm_collector.py login

# Одна ВМ
python3 vm_collector.py collect --host app-01 --workers 1

# Все ВМ, явно перечисленные в hosts.csv
python3 vm_collector.py collect --workers 8 --command-timeout 120 --retries 1

# Минимальный сбор без полного списка ПО (если он не нужен)
python3 vm_collector.py collect --level core --workers 8 --command-timeout 120 --retries 1
```

По умолчанию используется `--level full`: собираются и установленные пакеты (Linux dpkg/RPM и Windows Uninstall registry), и остальные команды уровня full. `--level core` теперь только явный облегчённый режим, не включающий список установленных пакетов.

Для обнаружения узлов напрямую через Teleport предусмотрен режим. Обязательная метка ограничивает выбор ресурсов только теми, которые явно помечены как виртуальные машины; `--site` ограничивает proxy/кластер. Подставьте реальные значения из локальной конфигурации Teleport. Профиль ОС определяется по меткам `profile`, `os`, `operating_system` или `platform`; если меток ОС нет, задайте fallback явно. Не используйте fallback для смешанного парка, если ОС не размечена.

```bash
python3 vm_collector.py collect \
  --discover-all \
  --site SITE_NAME \
  --discover-label managed-vm=true \
  --level full --workers 6 --command-timeout 180 --retries 1
```

Если подходящая Teleport-метка отсутствует, сначала согласуйте и назначьте её ресурсам ВМ; не убирайте селектор ради опроса всех узлов. Если на всех выбранных узлах ОС однородна, допустимо явно указать, например, `--discover-default-profile linux`. Фильтры `--host`, `--organization`, `--system` и `--environment` остаются доступны для режима из `hosts.csv`; режим discovery намеренно заменяет этот список.

Архив содержит `summary.json`, `summary.csv`, `inventory.json`, метаданные выполнения и отдельный сырой вывод каждой команды. В `inventory.json` сведения группируются по типам сущностей, а активные соединения и явные зависимости выделяются в `external_dependencies` для последующего построения схем информационных систем.

Для передачи пакетов в `software-inventory-collector` расшифруйте архив в каталог с ограниченными правами и укажите извлечённый `inventory.json` как вход импорта. Не передавайте сырой вывод команд в LLM.

Некоторые команды firewall и сведения о процессах требуют разрешённого `sudo -n`. Они помечены как optional и не прерывают сбор, если права не выданы. Рекомендуется разрешать только перечисленные read-only команды, а не предоставлять общий root-доступ.
