# EVAL-13 — сведения о прогоне

- Дата: 01.08.2026.
- Контракт скилла: v1.1.1, локальная незакоммиченная версия перед публикацией PR.
- Исполнитель: отдельный свежий субагент Codex; точный идентификатор сборки средой
  не раскрыт.
- Контекст: субагент получил только путь к скиллу, пользовательский запрос и
  материал; каталог `evals` читать было запрещено.
- Сеть и платные API: не использовались.
- Рабочие артефакты: только новый временный каталог в `/tmp`; репозиторий не
  изменялся исполнителем.

Фактические runtime-команды:

- `python3 scripts/safe_fix_cli.py --help` — exit 0;
- `python3 scripts/safe_fix_cli.py snapshot --help` — exit 0;
- `python3 scripts/safe_fix_cli.py preview --help` — exit 0;
- `python3 scripts/safe_fix_cli.py snapshot --input <tmp>/snapshot-request.json --output <tmp>/source-snapshot.json` — exit 0;
- `python3 scripts/safe_fix_cli.py preview --input <tmp>/preview-request.json --output <tmp>/preview-result.json` — exit 0, `FIX-01` и `FIX-02` имеют состояние `PREVIEWED`;
- `approve` и `apply` не вызывались до явного подтверждения пользователя.

Это один синтетический поведенческий прогон, а не проверка на реальной
редакционной работе и не гарантия поведения другой модели.
