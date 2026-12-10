# CryptoCore API Reference (v1.0.0)

## Модуль cryptocore.modes

### class GCM(key: bytes, nonce: bytes = None)
Режим AES-GCM (AEAD).
- Параметры: key (16 байт), nonce (12 байт, если None — генерируется случайно).
- Метод encrypt(plaintext, aad=b"") -> bytes: возвращает nonce(12) + ciphertext + tag(16).
- Метод decrypt(data, aad=b"") -> bytes: проверяет тег, возвращает plaintext.
- Исключения: ValueError (длина ключа), AuthenticationError (неверный AAD/тег).

### Функции ecb, cbc, cfb, ofb, ctr
- *_encrypt(plaintext, key, iv) и *_decrypt(ciphertext, key, iv).
- Параметры: key (16 байт), iv (16 байт, кроме ECB).
- Исключения: ValueError (неверные длины).

## Модуль cryptocore.hash
- get_hasher(name: str) -> class: возвращает класс SHA256 или SHA3_256.
- Классы SHA256, SHA3_256: методы update(data), digest() -> bytes, hexdigest() -> str.

## Модуль cryptocore.mac
### class HMAC(key: bytes, hash_function: str = "sha256")
- Методы: update(data), digest() -> bytes, hexdigest() -> str.
- Статический метод: compute(key, message) -> str (одноразовый вызов).
- Исключения: ValueError.

## Модуль cryptocore.kdf
- pbkdf2_hmac_sha256(password, salt, iterations, dklen) -> bytes (RFC 2898).
- derive_key(master_key, context: str, length: int = 32) -> bytes (иерархия ключей).
- Исключения: ValueError (iterations < 1, dklen < 1).

## Модуль cryptocore.aead.etm
- encrypt(master_key, plaintext, aad=b"") -> bytes (Encrypt-then-MAC).
- decrypt(master_key, data, aad=b"") -> bytes.
- Исключения: AuthenticationError (неверный MAC).

## Модуль cryptocore.csprng
- generate_random_bytes(length: int) -> bytes.
- generate_key() -> bytes (16 байт).
- Исключения: CSPRNGError, ValueError.

## Совместимость
- Python 3.12+
- Зависимости: pycryptodome >= 3.20.0