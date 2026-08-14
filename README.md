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

Заполните локальные файлы. Они исключены из Git. Секреты в конфигурации не требуются: аутентификацией управляют действующие профили Teleport или SSH.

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
python3 vm_collector.py collect --host app-01 --level core --workers 1

# Все включённые ВМ
python3 vm_collector.py collect --level core --workers 8 --command-timeout 120 --retries 1

# Расширенная инвентаризация
python3 vm_collector.py collect --level full --workers 6 --command-timeout 180 --retries 1
```

Фильтры: `--site`, `--host`, `--organization`, `--system`, `--environment`.

Архив содержит `summary.json`, `summary.csv`, `inventory.json`, метаданные выполнения и отдельный сырой вывод каждой команды. В `inventory.json` сведения группируются по типам сущностей, а активные соединения и явные зависимости выделяются в `external_dependencies` для последующего построения схем информационных систем.

Некоторые команды firewall и сведения о процессах требуют разрешённого `sudo -n`. Они помечены как optional и не прерывают сбор, если права не выданы. Рекомендуется разрешать только перечисленные read-only команды, а не предоставлять общий root-доступ.

## Контроль публикации

Репозиторий содержит только обезличенные `*.exampl`. Перед каждым коммитом выполняется проверка, блокирующая рабочие конфигурации, внутренние адреса, сертификаты, ключи и результаты сбора.

```bash
git config core.hooksPath .githooks
python3 tools/check_repository_safety.py
python3 -m unittest discover -s tests -v
```
