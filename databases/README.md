# База Lite Antivirus 0.6 · 30 декабря 2026 года

Снимок для локальной проверки SHA-256. В папке только списки, двоичный индекс, сведения об источниках и утилита сборки. Образцы программ не скачивались.

| Источник | Файлы | Строк | Новых отпечатков |
|---|---|---:|---:|
| [Amit Ambekar, Malicious-Hash-Threat-List](https://github.com/amitambekar510/Malicious-Hash-Threat-List/tree/main/hashes/sha256) | aa.txt, ab.txt, ac.txt | 80 913 | 80 640 |
| [abuse.ch MalwareBazaar через Sylvode SD](https://github.com/sylvode/sd-signatures/blob/main/hashes/sha256/malwarebazaar.txt) | malwarebazaar.txt | 2 019 | 2 019 |
| [abuse.ch URLhaus через Sylvode SD](https://github.com/sylvode/sd-signatures/blob/main/hashes/sha256/urlhaus.txt) | urlhaus.txt | 429 | 393 |

Первые три части помечены автором как MIT. Заголовки сохранены. Для двух остальных действуют [условия abuse.ch](https://abuse.ch/terms-of-use/). См. [сведения об источниках Sylvode](SOURCES.md). Право на дальнейшее распространение этих данных не подтверждено. Перед публикацией или коммерческим использованием уточните условия.

Утилита node databases/pack.cjs читает локальные списки, проверяет синтаксис и исключает дубли. Бинарный индекс sha256.bin содержит отсортированные записи по 32 байта и входит в EXE как ресурс 102. Количество и контрольная сумма записаны в manifest.json. Для замены снимка повторите упаковку после проверки новых списков и пересоберите приложение. Ежедневно обновляются Signature Base и все пять рабочих списков. Архивные снимки MalwareBazaar дали ещё 11 993 уникальных отпечатка и остаются в составе встроенного индекса. Всего с исходной базой 96 223 записи.

## Архивы Sylvode SD
- [mb-5.txt · 2026-12-28](https://github.com/sylvode/sd-signatures/blob/0259a07ec459a33924eb412f636dd3189111ef08/hashes/sha256/malwarebazaar.txt)
- [mb-10.txt · 2026-12-26](https://github.com/sylvode/sd-signatures/blob/77a8d47e3ee6ba37a4382dd8565232cad27ba42e/hashes/sha256/malwarebazaar.txt)
- [mb-15.txt · 2026-12-24](https://github.com/sylvode/sd-signatures/blob/296374873ff6b5b07610fa47221ae847bf63bdd2/hashes/sha256/malwarebazaar.txt)
- [mb-20.txt · 2026-12-23](https://github.com/sylvode/sd-signatures/blob/6b15e123a3ecf56245279459e639fa5243ce5b49/hashes/sha256/malwarebazaar.txt)
- [mb-25.txt · 2026-12-17](https://github.com/sylvode/sd-signatures/blob/2410f7f8ea0dd942f4911949a2c8909ac5570fc6/hashes/sha256/malwarebazaar.txt)
- [mb-29.txt · 2026-12-16](https://github.com/sylvode/sd-signatures/blob/26a2d5edd32986c9b4e1a3523730ef735023bd3a/hashes/sha256/malwarebazaar.txt)

Совпадение отражает оценку поставщика. Легитимные программы тоже могут попасть в список. Проверка формата не подтверждает вредоносность каждого объекта.
