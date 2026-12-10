# Security Policy

## Reporting a Vulnerability
Это учебный проект. Если нашли уязвимость, создайте Issue на GitHub или свяжитесь с автором.

## Security Checklist
- [x] Нет захардкоженных ключей.
- [x] os.urandom для случайных чисел.
- [x] Проверка тега до расшифрования (GCM).
- [x] Constant-time сравнение тегов.
- [x] Валидация длин ключей и IV.