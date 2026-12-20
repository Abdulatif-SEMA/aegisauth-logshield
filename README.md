# AegisAuth & LogShield

Локальный прототип системы аутентификации и анализа журналов безопасности (RBAC + оценка рисков входов).

## Состав проекта

- `backend/` — FastAPI, SQLAlchemy, SQLite, PyJWT, Passlib (`bcrypt`)
  - `config.py` — настройки JWT и пути к БД
  - `database.py` — модели `User` и `SecurityLog`
  - `auth.py` — хэширование паролей и выпуск/проверка JWT-токенов
  - `rules.py` — правила оценки риска (серия неудачных входов, попытки доступа без прав, новый IP, новое устройство)
  - `main.py` — API аутентификации, сводки логов, выгрузка JSON/CSV, проверка пароля и аудит конфигурации
- `frontend/index.html` — веб-интерфейс для управления сессией, просмотра журнала и экспорта отчётов

## Запуск

### 1. Бэкенд
```powershell
cd backend
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload