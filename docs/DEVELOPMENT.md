# Разработка CryptoCore

## Архитектура
- cryptocore.modes — AES-режимы (ECB, CBC, CFB, OFB, CTR, GCM).
- cryptocore.hash — SHA-256, SHA3-256.
- cryptocore.mac — HMAC.
- cryptocore.kdf — PBKDF2, иерархия ключей.
- cryptocore.aead — Encrypt-then-MAC.
- cryptocore.csprng — случайные числа.
- cryptocore.cli_parser — CLI.

## Как добавить новый режим
1. Создай src/cryptocore/modes/newmode.py с функциями *_encrypt и *_decrypt.
2. Добавь импорт в src/cryptocore/modes/__init__.py.
3. Добавь название в BLOCK_MODES или STREAM_MODES в cli_parser.py.
4. Добавь обработку в _do_encrypt и _do_decrypt.
5. Напиши тесты в tests/unit/test_newmode.py.

## Запуск тестов
- python tests/run_tests.py (unit + integration)
- python tests/run_tests.py --unit (только unit)
- python tests/run_tests.py --perf (с тяжелыми тестами PBKDF2)

## Стиль кода
- PEP 8.
- Модульный docstring в каждом .py.
- Type hints где возможно.
- Без глобального состояния.

## Git Flow
- Ветки feat/xxx, fix/xxx.
- Коммиты Conventional Commits (feat:, fix:, docs:).
- PR в main с описанием и тестами.

## Зависимости
- pycryptodome — AES-примитив.
- openssl — для тестов совместимости (опционально).

## Граф зависимостей
csprng -> modes -> cli_parser
file_io -> modes
hash_io -> hash
mac -> kdf
ctr + mac -> aead