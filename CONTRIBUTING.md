# Участие в проекте

Сообщения об ошибках, предложения и pull request принимаются в [GitHub](https://github.com/Dudod1n/KPOT). Для существенного изменения сначала откройте issue с задачей и ожидаемым поведением.

## Подготовка окружения

Нужны Git и Rust 1.90 или новее. Python 3.11 или новее используется только для интеграционных проверок и подготовки ресурсов; приложение от него не зависит.

```sh
git clone https://github.com/Dudod1n/KPOT.git
cd KPOT
git switch dev
cargo build --locked --bins
```

Для тестов SSH создайте виртуальное окружение и установите зависимости:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
```

В PowerShell используйте `py -3 -m venv .venv` и `.\.venv\Scripts\python.exe` вместо `.venv/bin/python`.

В Debian/Ubuntu для создания окружения может потребоваться пакет `python3-venv`.

На Linux нужна графическая сессия X11/Wayland для окна; для отдельной проверки трея — `dbus-run-session`. Проверка SSH-agent использует команды `ssh-agent` и `ssh-add` из OpenSSH, если они доступны.

## Проверки

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --locked --bins
python scripts/build_icons.py --check
python -m unittest discover -s tests -p 'test_*.py' -v
python scripts/check_rust.py -v
```

Выполняйте команды Python из виртуального окружения. `scripts/check_rust.py` запускает временные SSH-серверы AsyncSSH на loopback-адресах и проверяет собранный `target/debug/krot-cli`. Для другого бинарника задайте переменную `KROT_RUST_BIN`.

Сценарии охватывают L/R/D, два jump-хоста, пароль, зашифрованный ключ, SSH-agent, смену ключа узла, переподключение, отмену, восстановление, локальный протокол и освобождение соединений. Пользовательские настройки и SSH-серверы для них не нужны. Проверка агента пропускается на Windows и при отсутствии OpenSSH.

### Серверный помощник UDP

`proto/` — формат кадров UDP-канала и общие метрики, `relay/` — серверный помощник `krot-relay` (только Linux, без tokio). Клиент встраивает статические сборки помощника для `x86_64` и `aarch64` из каталога `KROT_RELAY_DIR` (файлы `krot-relay-x86_64` и `krot-relay-aarch64`) и считает их SHA-256 при сборке. Без этой переменной клиент собирается без помощника; CI и выпуск задают `KROT_REQUIRE_RELAY=1`, и тогда сборка без обоих файлов завершается ошибкой.

Запускайте команды из корня проекта. Если `CARGO_TARGET_DIR` задан, используйте абсолютный путь. Сохраните эти переменные для повторных проверок.

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export KROT_RELAY_DIR="$CARGO_TARGET_DIR/relay-bin" KROT_REQUIRE_RELAY=1
mkdir -p "$KROT_RELAY_DIR"
cargo build --locked -p krot-relay --profile relay --target x86_64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --locked -p krot-relay --profile relay --target aarch64-unknown-linux-musl
cp "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/relay/krot-relay" "$KROT_RELAY_DIR/krot-relay-x86_64"
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/relay/krot-relay" "$KROT_RELAY_DIR/krot-relay-aarch64"
cargo build --locked --bins
```

Тесты помощника под `aarch64` запускаются через `qemu-user`: задайте `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64` и `KROT_RELAY_RUNNER=qemu-aarch64`.

Linux-тест трея запускается отдельно на изолированной D-Bus шине:

```sh
dbus-run-session -- cargo test --locked --test tray_linux -- --ignored
```

### Сверка файлов с HEAD

Перед ускоренной проверкой Windows и перед очисткой дерева после слияния сверяйте отслеживаемые файлы с HEAD из корня worktree. Временный индекс без сохранённых размеров и времени изменения файлов позволяет обнаружить правки, которые пропускает обычный `git status`. Индекс разработчика сохраняется. При ненулевом коде выхода остановитесь и сохраните дерево. Проверки ветки, исходного индекса и неотслеживаемых файлов остаются обязательными.

```sh
python3 -B - <<'PY'
import os
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    env = dict(os.environ, GIT_INDEX_FILE=os.path.join(tmp, "index"))
    git = ["git", "-c", "core.fsmonitor=false", "-c", "core.sparseCheckout=false",
           "-c", "core.splitIndex=false", "-c", "core.trustctime=true",
           "-c", "core.ignoreCase=false", "-c", "diff.autoRefreshIndex=true"]
    subprocess.run([*git, "read-tree", "HEAD"], env=env, check=True)
    subprocess.run([*git, "diff", "--quiet", "--no-ext-diff", "--no-textconv",
                    "--ignore-submodules=none", "HEAD", "--"], env=env, check=True)
PY
```

### Промежуточные проверки Windows

Сокращайте только повторный локальный прогон той же задачи в том же чистом worktree при неизменных ветке, BASE и окружении. Запускайте команды из корня worktree. В `FULL_SHA` укажите полный SHA коммита, на котором успешно прошли все локальные проверки.

```sh
git -c core.fsmonitor=false ls-files -v
git -c core.fsmonitor=false -c core.ignoreCase=false -c core.untrackedCache=false status --porcelain --untracked-files=normal
git merge-base --is-ancestor "$FULL_SHA" HEAD
git diff --no-relative --no-renames --name-status "$FULL_SHA" HEAD
```

В выводе `ls-files -v` не должно быть записей с меткой `S` или строчной буквой в начале. Такие флаги индекса могут скрыть изменения. При их наличии остановитесь и сохраните данные. Требуются пустой вывод `status`, успешные `merge-base` и [сверка файлов с HEAD](#сверка-файлов-с-head), а также непустой `diff` только со статусом `M` для одного или обоих файлов `tests/autostart_windows.rs` и `tests/scheduler_windows.rs`.

Для ускоренного прогона на Linux должны быть уже установлены таргет Rust `x86_64-pc-windows-gnu` и рабочий комплект MinGW-w64. Минимальный набор инструментов включает `x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-ar`, `x86_64-w64-mingw32-windres` и `x86_64-w64-mingw32-dlltool`. Используйте прежние `CARGO_TARGET_DIR` и `KROT_RELAY_DIR` с обеими сборками relay при `KROT_REQUIRE_RELAY=1`. Если комплект неполон или любое другое условие не выполнено, сразу проведите полный локальный прогон без установки дополнительных инструментов.

```sh
cargo fmt --all --check
cargo clippy -p krot --target x86_64-pc-windows-gnu --locked --test autostart_windows --test scheduler_windows -- -D warnings
cargo test -p krot --target x86_64-pc-windows-gnu --locked --test autostart_windows --test scheduler_windows --no-run
```

Ошибка любой из этих проверок блокирует push. Успешный результат действителен только при неизменном HEAD.

Тесты запускаются на Windows в обычном CI. После разрешённого push в рабочую ветку найдите последний запуск `.github/workflows/rust.yml` по событию `push` с точным совпадением ветки и SHA. В текущей попытке этого запуска проверьте шаг `Run cargo test --workspace --locked` задания `rust (windows-latest)`. При ошибке сразу начните исправление по логу, не дожидаясь остальных заданий. Это только ранняя диагностика. Перед рекомендацией слияния обязателен успешный полный CI для этого SHA.

## Устройство кода

SSH и обращения к фоновому процессу выполняются вне потока окна. Формат конфигурации и локальный протокол требуют совместимости между окном, CLI и фоновым процессом.

## Изменения и pull request

- Порядок работы — GitHub Flow: ветка от `dev` → коммиты и push → PR в `dev` → ревью по [REVIEW.md](REVIEW.md) и CI → слияние. Формат веток, коммитов и заголовков PR описан в [AGENTS.md](AGENTS.md#порядок-работы), выпуск — в [руководстве по релизам](docs/RELEASING.md).
- Для изменения поведения добавляйте проверку результата.
- Сохраняйте защиту паролей, проверку ключей узлов, атомарную запись и освобождение сетевых ресурсов.
- Пользовательские изменения и исправления добавляйте в раздел «Не выпущено» (создайте его при необходимости) файла [CHANGELOG.md](CHANGELOG.md).

Иконки воспроизводятся командой `python scripts/build_icons.py`. Если изменили генератор, обновите ресурсы в `assets` и выполните проверку с `--check`.

### Удаление ветки задачи

После слияния PR координатор удаляет только ветку своей задачи. При ошибке или сомнении остановите очистку этой задачи и сообщите причину.

1. Подтвердите статус PR `MERGED` в `dev`. Оба репозитория PR, адрес чтения и единственный адрес отправки `origin` должны указывать на этот проект. Сохраните в `branch` имя исходной ветки PR, в `head` — её полный SHA. Сверьте их с веткой задачи и SHA из ревью. Обновите `origin/dev` и проверьте, что она содержит коммит слияния из PR. При squash этот коммит отличается от исходного `head`.
2. Сохраните `main`, `dev`, защищённые ветки и ветки, которые служат источником или базой любого открытого PR.
3. До удаления на GitHub проверьте локальное состояние. При расхождении или недоступности любого дерева сохраните ветку и данные.
   - Если локальная ветка существует, она должна указывать на `$head`. По `git worktree list --porcelain` убедитесь, что ветка не занята в другом дереве. Проверьте также незавершённые `rebase` и `bisect` во всех деревьях, включая `detached HEAD`. Если операция затрагивает эту ветку или определить ветку нельзя, остановитесь.
   - Если дерево задачи существует, сверьте его путь и убедитесь, что оно не используется и не заблокировано. В нём должны совпадать `git branch --show-current` с `$branch` и `git rev-parse HEAD` с `$head`.
   - В дереве задачи проверьте `git -c core.fsmonitor=false ls-files -v`. При метке `S` или любой строчной букве в начале записи остановитесь. Флаги `skip-worktree` и `assume-unchanged` могут скрывать изменения.
   - Проверьте также игнорируемые файлы и различия в регистре имён. Обе команды должны завершиться успешно с пустым выводом.

     ```sh
     git -c core.fsmonitor=false -c core.ignoreCase=false -c core.untrackedCache=false status --short --ignored --untracked-files=all
     git -c core.fsmonitor=false -c core.ignoreCase=false -c core.untrackedCache=false ls-files --others
     ```

   - В том же дереве выполните [сверку файлов с HEAD](#сверка-файлов-с-head). Если дерево уже удалено, пропустите проверки его содержимого.
4. Проверьте точную ссылку `refs/heads/$branch` через `git ls-remote --heads origin`. При другом SHA остановитесь. Если запрос успешно подтвердил отсутствие ветки, переходите к шагу 5. При совпадении SHA выполните `git push --no-follow-tags --force-with-lease="refs/heads/$branch:$head" origin ":refs/heads/$branch"`. Это удаление одной ветки с проверкой SHA на сервере. Повторным запросом подтвердите её отсутствие.
5. Повторите шаг 3 перед локальной очисткой. Из основного рабочего дерева удалите оставшееся дерево задачи командой `git worktree remove` для проверенного пути без `--force`. Удалите локальную ветку задачи, только если она свободна во всех рабочих деревьях и по-прежнему указывает на `$head`. Проверьте результат через `git branch --list` и `git worktree list`. Сообщите владельцу, что удалено, что уже отсутствовало и что сохранено.

## Лицензия

Вклад в код проекта принимается по GNU GPL версии 3, `GPL-3.0-only`. Добавляйте только код и ресурсы, которые вы вправе распространять на совместимых условиях. Уведомления и лицензии зависимостей сохраняйте; порядок подготовки релиза описан в [docs/RELEASING.md](docs/RELEASING.md).
