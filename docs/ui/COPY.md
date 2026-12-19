# Terminal copy

Strings for the CLI and terminal UI. Ids are stable, text can change. English and Russian carry the same facts.

Voice: state first, one fact per line, no blame.

## Errors

One line. When a fix exists, it follows the second period.

| id | en | ru |
|----|----|----|
| root_failed | `error: root failed. Try again or reboot.` | `ошибка: root не получен. Повторите или перезагрузите.` |
| handover_failed | `error: handover failed. Root was not passed to the manager.` | `ошибка: передача не удалась. Root не передан менеджеру.` |
| guard_loaded | `error: guard still loaded. Unload the module and retry.` | `ошибка: guard всё ещё загружен. Выгрузите модуль и повторите.` |
| profile_unsupported | `error: profile unsupported. No profile matches this kernel.` | `ошибка: профиль не поддерживается. Для этого ядра нет профиля.` |

## Dialogs

Buttons are verbs, not sentences. The safe action is never the default.

| id | en | ru |
|----|----|----|
| confirm_ok | `Confirm` | `Подтвердить` |
| confirm_cancel | `Cancel` | `Отмена` |
| reboot_title | `Reboot required` | `Нужна перезагрузка` |
| reboot_body | `Changes apply after reboot.` | `Изменения вступят после перезагрузки.` |
| reboot_now | `Reboot now` | `Перезагрузить` |
| reboot_later | `Later` | `Позже` |

## Empty states

A period, no hint unless there is a real next step.

| id | en | ru |
|----|----|----|
| no_modules | `No modules installed.` | `Модули не установлены.` |
| no_logs | `No logs yet.` | `Логов пока нет.` |

## Toasts

No period. One event per toast.

| id | en | ru |
|----|----|----|
| saved | `Settings saved` | `Настройки сохранены` |
| installed | `Module installed` | `Модуль установлен` |
| removed | `Module removed` | `Модуль удалён` |
| root_granted | `Root granted` | `Root выдан` |
| root_denied | `Root denied` | `Root отклонён` |
| reboot_to_apply | `Reboot to apply` | `Перезагрузите для применения` |
| update_available | `Update available` | `Есть обновление` |
| copied | `Copied` | `Скопировано` |

## Status lines

`label: value`, no period. The value is a plain word or number.

| id | en | ru |
|----|----|----|
| root | `root: ok (uid 0)` | `root: есть (uid 0)` |
| daemon | `daemon: running` | `демон: работает` |
| guard | `guard: not loaded` | `guard: не загружен` |
| profile | `profile: default` | `профиль: по умолчанию` |
| modules | `modules: 4` | `модули: 4` |
| logs | `logs: 128` | `логи: 128` |

## Do

- Put the state first: `error:`, `warn:`, `ok:`.
- Name the part that failed: guard, profile, daemon.
- Add the next step when the user has one.
- Keep Russian as short as English: `Отмена`, not `Отменить действие`.
- Keep module and tool names in Latin: guard, root, GKI.
- Use neutral Russian: `не удалось`, not `вы не смогли`.
- Check the line still fits an 80 column terminal in Russian.

## Don't

- No `Oops`, `Something went wrong`, `Please try again`.
- No exclamation marks, emoji, or em dashes.
- No blame: `No profile matches this kernel`, not `Wrong profile`.
- No two errors in one line.
- No period on toasts and status lines.
