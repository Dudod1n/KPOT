# Инструкции проекта

## Порядок работы

GitHub Flow: ветка от `dev` → коммиты и push → PR в `dev` → ревью и CI → слияние. `main` обновляется только PR `dev → main` при выпуске, см. [docs/RELEASING.md](docs/RELEASING.md).

- Ветка: `<тип>/<кратко-латиницей>`, с задачей — `<тип>/<номер>-<кратко>`, например `fix/42-ipv6-reject`.
- Коммит и заголовок PR: `<тип>(<область>): <описание>`. Типы: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `release`. Описание на русском, со строчной буквы, без точки, о результате.
- Связанные правки — в одном PR, задача — строкой `Closes #N`.
- Перед push изменения кода выполни [проверки](CONTRIBUTING.md#проверки). Ревью — по [REVIEW.md](REVIEW.md): в Claude Code встроенный `/code-review`, в Codex `/review`.

## Agent skills

Скиллы [mattpocock/skills](https://github.com/mattpocock/skills) лежат в `.agents/skills/`, `.claude/skills` — ссылка на этот каталог, версии — в `skills-lock.json`, обновление — `npx skills update -p`. Крупная работа: `/grill-with-docs` → `/to-spec` → `/to-tickets` → `/implement`. Входящие задачи разбирает `/triage`.

- Issue tracker: GitHub Issues этого репозитория, см. `docs/agents/issue-tracker.md`.
- Triage labels: пять стандартных ролей, см. `docs/agents/triage-labels.md`.
- Domain docs: single-context, `GLOSSARY.md` и `docs/adr/` в корне, см. `docs/agents/domain.md`.

## Git и GitHub

Автора и коммитера задавай переменными только на время `git commit`: Codex — `Codex` и `codex@kpot.invalid`, Claude Code — `Claude` и `noreply@anthropic.com`. Служебные строки вроде `Co-Authored-By:` в сообщение не добавляй.

```bash
GIT_AUTHOR_NAME=<имя> GIT_AUTHOR_EMAIL=<адрес> \
  GIT_COMMITTER_NAME=<имя> GIT_COMMITTER_EMAIL=<адрес> \
  git commit -m "<сообщение>"
```

Код и историю меняй только локальным `git`. Коммиты и ветки на стороне GitHub (`push_files`, `create_or_update_file`, `create_branch`, запись через `gh api`) записываются от владельца токена в обход авторства.

Без спроса можно создавать и обновлять PR, комментарии и задачи, ставить существующие метки и читать Actions. Остальное — только с согласия пользователя: слияние PR и обновление его ветки, закрытие задачи или PR, запуск и отмена workflow, изменение меток и настроек репозитория.

Ссылки на сессии агентов (`https://claude.ai/code/session_…` и подобные) нигде не публикуй.
