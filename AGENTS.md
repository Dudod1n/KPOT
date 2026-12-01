# Инструкции проекта

## Порядок работы

GitHub Flow: ветка от `dev` → коммиты и push → PR в `dev` → ревью и проверки → слияние.
`main` обновляется только PR `dev → main`, см. [docs/RELEASING.md](docs/RELEASING.md).

- Ветка: `<тип>/<кратко-латиницей>`, с задачей — `<тип>/<номер>-<кратко>`, например `fix/42-ipv6-reject`.
- Коммит и заголовок PR: `<тип>(<область>): <описание>`. Типы: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `release`. Область можно опустить. Описание на русском, со строчной буквы, без точки, о результате.
- Связанные правки — в одном PR. Описание PR заполняй по шаблону; задачу указывай строкой `Closes #N`.
- Задаче, созданной через API или MCP, ставь метку типа явно: `bug`, `enhancement` или `documentation`.
- Перед push изменения кода выполни проверки из [CONTRIBUTING.md](CONTRIBUTING.md#проверки).
- Ревью идёт по [REVIEW.md](REVIEW.md).

## Agent skills

Скиллы [mattpocock/skills](https://github.com/mattpocock/skills) лежат в `.agents/skills/`, `.claude/skills` — ссылка на этот каталог. Версии записаны в `skills-lock.json`, обновление — `npx skills update -p`.

Крупная работа идёт так: `/grill-with-docs` → `/to-spec` → `/to-tickets` → `/implement`. Входящие задачи разбирает `/triage`. Ревью выполняет встроенный `/code-review` по [REVIEW.md](REVIEW.md).

### Issue tracker

Задачи в GitHub Issues этого репозитория. См. `docs/agents/issue-tracker.md`.

### Triage labels

Пять стандартных ролей, метки по умолчанию. См. `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` и `docs/adr/` в корне. См. `docs/agents/domain.md`.

## Авторство коммитов Git

Автора и коммитера задавай переменными окружения только на время вызова `git commit`. Codex — `Codex` и `codex@kpot.invalid`, Claude Code — `Claude` и `noreply@anthropic.com`.

```bash
GIT_AUTHOR_NAME=<имя> GIT_AUTHOR_EMAIL=<адрес> \
  GIT_COMMITTER_NAME=<имя> GIT_COMMITTER_EMAIL=<адрес> \
  git commit -m "<сообщение>"
```

Не добавляй в сообщение коммита служебные строки вроде `Co-Authored-By:` или `Claude-Session:`.

## Git и GitHub

Код и историю меняй только локальным `git`: ветки, коммиты, `rebase`, `push` в свою ветку. Не создавай коммиты и ветки на стороне GitHub (`push_files`, `create_or_update_file`, `create_branch`, запись через `gh api`): они записываются от владельца токена в обход правил авторства.

С GitHub как с платформой работай через GitHub MCP, а если он недоступен — через `gh`. Без спроса можно создавать и обновлять PR, комментарии и задачи, ставить существующие метки и читать Actions. Любое другое изменяющее действие — только с явного согласия пользователя: слияние PR и обновление его ветки, закрытие задачи или PR, запуск и отмена workflow, изменение меток и настроек репозитория.

Не публикуй ссылки на сессии и задачи агентов (например, `https://claude.ai/code/session_…`) нигде: в коммитах, PR, комментариях, задачах и файлах репозитория.
