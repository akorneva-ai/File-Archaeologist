import fnmatch
import os
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

import analysis
import navigation
import utils

TYPE_DIR = "dir"
TYPE_FILE = "file"
TYPE_LINK = "link"

MAX_DEPTH = 60
MAX_RESULTS = 1000
SYSTEM_EXTENSIONS = (".exe", ".dll", ".sys", ".drv", ".ocx", ".msi")

SKIP_DIR_NAMES = frozenset({
    "$recycle.bin", "$windows.~bt", "$windows.~ws", "perflogs",
    "recovery", "system volume information",
})


def _path_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(str(path))).lower()


def _is_system_dir(path: str) -> bool:
    name = os.path.basename(_path_key(path))
    return name in SKIP_DIR_NAMES or name == "windows"


def _walk_files(path: str, depth: int = 0, skip_system: bool = False,
                visited: Optional[set] = None) -> Iterator[Dict[str, Any]]:
    if visited is None:
        visited = set()

    if depth > MAX_DEPTH:
        return

    key = _path_key(path)
    if key in visited:
        return
    visited.add(key)

    success, items = navigation.list_directory(path)
    if not success:
        return

    for item in items:
        name = str(item["name"])
        item_path = os.path.join(path, name)

        if item["type"] == TYPE_DIR:
            if skip_system and _is_system_dir(item_path):
                continue
            yield from _walk_files(item_path, depth + 1, skip_system, visited)
        elif item["type"] == TYPE_FILE:
            result = dict(item)
            result["path"] = item_path
            result["ext"] = os.path.splitext(name)[1].lower()
            yield result


def _walk_files_safe(path: str, max_depth: int = MAX_DEPTH
                     ) -> Iterator[Dict[str, Any]]:
    if max_depth > MAX_DEPTH:
        max_depth = MAX_DEPTH
    return _walk_files(path, 0, False, set())


def _limit(results: List[Any]) -> List[Any]:
    return results[:MAX_RESULTS]


def _normalize_extension(extension: str) -> str:
    extension = str(extension).strip().strip("*").lower()
    if not extension:
        return ""
    if not extension.startswith("."):
        extension = "." + extension
    return extension


def find_files_windows(pattern: str, path: str, case_sensitive: bool = False,
                       max_depth: int = MAX_DEPTH) -> List[str]:
    is_valid, _ = utils.validate_windows_path(path)
    if not is_valid:
        return []

    pattern = str(pattern).strip() or "*"
    if not case_sensitive:
        pattern = pattern.lower()

    results: List[str] = []

    for item in _walk_files(path, 0, True, set()):
        name = str(item["name"])
        compare_name = name if case_sensitive else name.lower()

        if fnmatch.fnmatchcase(compare_name, pattern):
            results.append(item["path"])
            if len(results) >= MAX_RESULTS:
                break

    return results


def find_by_windows_extension(extensions: List[str], path: str) -> List[str]:
    is_valid, _ = utils.validate_windows_path(path)
    if not is_valid:
        return []

    wanted = {_normalize_extension(ext) for ext in extensions}
    wanted.discard("")
    if not wanted:
        return []

    results: List[str] = []

    for item in _walk_files(path, 0, True, set()):
        if item["ext"] in wanted:
            results.append(item["path"])
            if len(results) >= MAX_RESULTS:
                break

    return results


def find_large_files_windows(min_size_mb: float, path: str
                             ) -> List[Dict[str, Any]]:
    is_valid, _ = utils.validate_windows_path(path)
    if not is_valid:
        return []

    min_size_bytes = float(min_size_mb) * 1024 * 1024
    results: List[Dict[str, Any]] = []

    for item in _walk_files(path, 0, True, set()):
        size = int(item.get("size", 0))
        if size < min_size_bytes:
            continue

        results.append({
            "path": item["path"],
            "size_mb": round(size / (1024 * 1024), 1),
            "type": item["ext"] or "no_extension",
            "size": size,
        })

    results.sort(key=lambda entry: entry["size"], reverse=True)
    return _limit(results)


def find_windows_system_files(path: str = "") -> List[str]:
    roots: List[str] = []

    if path:
        roots.append(path)

    try:
        folders = navigation.get_windows_special_folders()
    except Exception:
        folders = {}

    windows_dir = folders.get("Windows")
    if windows_dir and os.path.isdir(windows_dir):
        roots.append(windows_dir)

    results: List[str] = []
    seen = set()

    for root in roots:
        for item in _walk_files(root, 0, True, set()):
            if item["ext"] not in SYSTEM_EXTENSIONS:
                continue

            key = _path_key(item["path"])
            if key in seen:
                continue
            seen.add(key)
            results.append(item["path"])

            if len(results) >= MAX_RESULTS:
                return results

    return results


def format_windows_search_results(results: List, search_type: str) -> None:
    if not results:
        print("  (ничего не найдено)")
        return

    print("  Найдено: {0}".format(len(results)))
    print("  " + "-" * 70)

    if search_type in ("pattern", "extension", "system"):
        for entry in results:
            print("  {0}".format(entry))
        return

    if search_type == "large":
        print("  {0:>12}  {1:<10}  {2}".format("Размер", "Тип", "Путь"))
        for entry in results:
            print("  {0:>12}  {1:<10}  {2}".format(
                utils.format_size(entry["size"]),
                entry["type"],
                entry["path"],
            ))
        return

    if search_type == "text":
        for entry in results:
            path, lines = entry
            numbers = ", ".join(str(number) for number in lines[:10])
            print("  {0}".format(path))
            print("      строки: {0}".format(numbers))
        return

    if search_type == "smart":
        for entry in results:
            path, score = entry
            print("  {0:.2f}  {1}".format(score, path))
        return

    for entry in results:
        print("  {0}".format(entry))


ENCODINGS = ("utf-8", "cp1251", "cp866", "utf-16")


def _read_text(path: str, max_bytes: int) -> Optional[str]:
    try:
        with open(path, "rb") as file:
            raw = file.read(max_bytes + 1)
    except OSError:
        return None

    if len(raw) > max_bytes:
        return None

    if b"\x00" in raw[:2048] and not raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return None

    for encoding in ENCODINGS:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue

    return raw.decode("utf-8", errors="ignore")


def recursive_content_search(root_path: str, search_pattern: str,
                             file_extensions: Optional[List[str]] = None,
                             content_cache: Optional[Dict[str, str]] = None,
                             max_file_size_mb: float = 5.0,
                             max_depth: int = MAX_DEPTH
                             ) -> List[Tuple[str, List[int]]]:
    is_valid, _ = utils.validate_windows_path(root_path)
    if not is_valid:
        return []

    try:
        regex = re.compile(search_pattern)
    except re.error:
        regex = re.compile(re.escape(search_pattern))

    if content_cache is None:
        content_cache = {}

    extensions = None
    if file_extensions:
        extensions = {_normalize_extension(ext) for ext in file_extensions}
        extensions.discard("")

    max_bytes = int(max_file_size_mb * 1024 * 1024)
    results: List[Tuple[str, List[int]]] = []

    for item in _walk_files(root_path, 0, True, set()):
        if extensions is not None and item["ext"] not in extensions:
            continue

        if int(item.get("size", 0)) > max_bytes:
            continue

        item_path = item["path"]
        lines_found: List[int] = []

        text = content_cache.get(item_path)
        if text is None:
            text = _read_text(item_path, max_bytes)
            if text is None:
                continue
            content_cache[item_path] = text

        for number, line in enumerate(text.splitlines(), 1):
            if regex.search(line):
                lines_found.append(number)

        if lines_found:
            results.append((item_path, lines_found))
            if len(results) >= MAX_RESULTS:
                break

    return results


def search_menu_handler(current_path: str) -> bool:
    if not os.path.isdir(current_path):
        print("  [-] Текущий каталог недоступен: {0}".format(current_path))
        return False

    while True:
        print("\n=== Поиск: {0} ===".format(current_path))
        print("  1. Поиск по маске (*.txt, report*)")
        print("  2. Поиск по расширениям (.exe, .dll)")
        print("  3. Поиск крупных файлов")
        print("  4. Поиск системных файлов Windows")
        print("  5. Поиск текста в файлах")
        print("  6. Статистика текущего каталога")
        print("  0. Назад")

        choice = input("  Выбор: ").strip()

        match choice:
            case "1":
                pattern = input("  Маска: ").strip() or "*"
                found = find_files_windows(pattern, current_path)
                format_windows_search_results(found, "pattern")

            case "2":
                raw = input("  Расширения через запятую: ").strip()
                extensions = [part for part in raw.split(",") if part.strip()]
                found = find_by_windows_extension(extensions, current_path)
                format_windows_search_results(found, "extension")

            case "3":
                try:
                    min_size = float(input("  Минимальный размер, МБ: ").strip())
                except ValueError:
                    print("  [-] Нужно число")
                    continue
                found = find_large_files_windows(min_size, current_path)
                format_windows_search_results(found, "large")

            case "4":
                found = find_windows_system_files(current_path)
                format_windows_search_results(found, "system")

            case "5":
                text = input("  Текст или regex: ").strip()
                if not text:
                    continue
                found = recursive_content_search(current_path, text)
                format_windows_search_results(found, "text")

            case "6":
                analysis.show_windows_directory_stats(current_path)

            case "0":
                return False

            case _:
                print("  [-] Неизвестная команда")
