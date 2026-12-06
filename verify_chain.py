# -*- coding: utf-8 -*-
"""
verify_chain.py — проверка tamper-evident hash-цепи (колодец Эха).

Формат строки цепи: дата время|имя_файла|prev_hash|new_hash
  * hash = sha256 от UTF-8 текста файла страницы, первые 16 hex-символов;
  * new_hash — хэш ВСЕГО содержимого страницы на момент записи строки;
  * prev_hash первой строки — хэш родового (genesis) слова;
  * на одну страницу может приходиться несколько строк (каждая допись
    страницы даёт новую строку), поэтому содержимое файла сверяется
    по ПОСЛЕДНЕЙ строке для каждой страницы.

Выход: 0 — цепь цела, 1 — найден разрыв (сообщение указывает строку и тип).
Только stdlib, Python 3.12.
"""
import argparse
import hashlib
import io
import os
import sys

# Консоль Windows часто не UTF-8; вывод по-русски не должен кракозябрить.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Родовое слово колодца Эха (из echo_well.py). Цепь начинается с его хэша.
GENESIS = "ECHO-GENESIS 2026-11-30 sanczia i zevs nachali pamyat cvetoma"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def read_text(path: str) -> str:
    with io.open(path, encoding="utf-8") as f:
        return f.read()


def fail(msg: str) -> None:
    print("РАЗРЫВ: " + msg)
    sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Проверка hash-цепи отпечатков (tamper-evident).")
    ap.add_argument("chain", help="путь к файлу цепи (otpechatki.txt)")
    ap.add_argument("--pages-dir", help="каталог страниц; если задан, "
                    "пересчитываются хэши страниц и сверяются с цепью")
    ap.add_argument("--genesis", default=GENESIS,
                    help="родовое слово для проверки первой строки "
                         "(пустая строка — пропустить проверку genesis)")
    args = ap.parse_args()

    if not os.path.isfile(args.chain):
        fail("файл цепи не найден: " + args.chain)

    rows = []
    with io.open(args.chain, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n").rstrip("\r")
            if not line.strip():
                continue
            parts = line.split("|")
            if len(parts) != 4:
                fail("строка %d: битый формат (ожидалось 4 поля через '|', "
                     "найдено %d)" % (lineno, len(parts)))
            rows.append((lineno, parts))

    if not rows:
        fail("цепь пуста")

    # 1.Genesis: prev первой строки должен равняться хэшу родового слова.
    if args.genesis:
        need = sha(args.genesis)
        if rows[0][1][2] != need:
            fail("строка %d: обрыв связи с genesis — ожидался %s, "
                 "в файле %s" % (rows[0][0], need, rows[0][1][2]))

    # 2. Связность prev -> new по всем строкам.
    for i in range(1, len(rows)):
        prev_lineno, prev_parts = rows[i - 1]
        lineno, parts = rows[i]
        if parts[2] != prev_parts[3]:
            fail("строка %d: обрыв связи — prev_hash %s не равен new_hash "
                 "предыдущей строки %d (%s)"
                 % (lineno, parts[2], prev_lineno, prev_parts[3]))

    # 3. Сверка содержимого страниц (по последней строке для каждой).
    pages_checked = 0
    if args.pages_dir:
        last = {}
        for lineno, parts in rows:
            last[parts[1]] = (lineno, parts[3])
        for name in sorted(last):
            lineno, digest = last[name]
            path = os.path.join(args.pages_dir, name)
            if not os.path.isfile(path):
                fail("пропуск: страница %s (строка %d) отсутствует в %s"
                     % (name, lineno, args.pages_dir))
            actual = sha(read_text(path))
            if actual != digest:
                fail("строка %d: несовпадение хэша страницы %s — в цепи %s, "
                     "пересчитано %s" % (lineno, name, digest, actual))
            pages_checked += 1

    print("цепочка цела: записей %d, страниц %d%s"
          % (len(rows), len({p[1] for _, p in rows}),
             ", хэши страниц сверены" if pages_checked else
             " (содержимое страниц не сверялось: не задан --pages-dir)"))
    sys.exit(0)


if __name__ == "__main__":
    main()