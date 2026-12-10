# CryptoCore User Guide

## Установка
### Windows / Linux / macOS
1. Склонируй репозиторий:
   git clone https://github.com/Katarsis435/Cryptocore.git
2. Перейди в папку:
   cd Cryptocore
3. Создай виртуальное окружение:
   python -m venv .venv
4. Активируй его:
   Windows: .venv\Scripts\activate
   Linux/macOS: source .venv/bin/activate
5. Установи зависимости:
   pip install -r requirements.txt
6. Установи сам пакет:
   pip install -e .

## Быстрый старт
- Зашифровать файл: cryptocore --algorithm aes --mode gcm --encrypt --key <hex> --input file.txt --output file.bin
- Хеш: cryptocore dgst --algorithm sha256 --input file.txt
- HMAC: cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file.txt
- Ключ из пароля: cryptocore derive --password "secret" --salt aabb

## Примеры
### 1. Шифрование (все режимы)
- ECB: cryptocore --algorithm aes --mode ecb --encrypt --key 000102...0f --input p.txt --output c.bin
- CBC/CFB/OFB/CTR: аналогично, IV генерируется автоматически.
- GCM (с AAD): cryptocore --algorithm aes --mode gcm --encrypt --key 000102...0f --aad aabb --input p.txt --output c.bin

### 2. Расшифрование
- cryptocore --algorithm aes --mode gcm --decrypt --key 000102...0f --aad aabb --input c.bin --output p.txt
- При неверном AAD или подмене данных: [ERROR] Authentication failed, код возврата 1.

### 3. Хеши
- SHA-256: cryptocore dgst --algorithm sha256 --input file.txt
- SHA3-256: cryptocore dgst --algorithm sha3-256 --input file.txt

### 4. HMAC
- Генерация: cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file.txt
- Проверка: cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file.txt --verify expected.hmac

### 5. KDF
- cryptocore derive --password "pass" --salt aabbcc --iterations 100000 --length 32
- Сохранить в файл (сырые байты): добавь --output key.bin.

### 6. AAD
AAD в GCM передаётся как hex-строка через --aad. Если AAD не совпадает при расшифровании — расшифрование падает.

## Troubleshooting
| Ошибка | Решение |
|--------|---------|
| command not found | Выполни pip install -e . |
| --key must be 16 bytes | Ключ в hex должен быть 32 символа (16 байт) |
| Authentication failed | Неверный AAD, ключ или файл был изменён |
| --hmac requires --key | Добавь --key <hex> |
| PBKDF2 работает медленно | Норма: 100k итераций ≈ 2 мин (чистый Python) |

## Best Practices (Security)
1. Ключи: Не хардкодь. Используй derive.
2. Режимы: Не используй ECB для реальных данных, только GCM/CBC+HMAC.
3. Пароли: Минимум 100 000 итераций, salt ≥ 16 байт.
4. Коды возврата: Всегда проверяй exit code (1 — ошибка).
5. Nonce: GCM генерирует nonce сам, не переиспользуй его.

## Cheatsheet
| Задача | Команда |
|---|---|
| Шифровать | cryptocore --algorithm aes --mode gcm --encrypt --key K --input F --output C |
| Хеш | cryptocore dgst --algorithm sha256 --input F |
| HMAC | cryptocore dgst --hmac --key K --input F |
| KDF | cryptocore derive --password P --iterations 100000 |

## Сравнение с OpenSSL / GPG
- OpenSSL: Криптографический швейцарский нож, но сложный CLI. CryptoCore проще для учебных задач.
- GPG: Шифрование с открытым ключом (асимметричное). CryptoCore — только симметричное.