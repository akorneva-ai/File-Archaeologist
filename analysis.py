import os
from collections import defaultdict
from typing import Dict, Any, Tuple

import utils
import navigation

TYPE_DIR = "dir"
TYPE_FILE = "file"
TYPE_LINK = "link"

def count_files(path: str, current_depth: int = 0, max_depth: int = 100) -> Tuple[bool, int]:
    if current_depth > max_depth:
        return False, 0

    if current_depth == 0:
        is_valid, _ = utils.validate_windows_path(path)
        if not is_valid:
            return False, 0

    success, items = navigation.list_directory(path)
    if not success:
        return False, 0

    total = 0
    for item in items:
        if item["type"] == TYPE_FILE:
            total += 1
        elif item["type"] == TYPE_DIR:
            name = str(item["name"])
            item_path = os.path.join(path, name)
            _, sub_total = count_files(item_path, current_depth + 1, max_depth)
            total += sub_total

    return True, total

def count_bytes(path: str, current_depth: int = 0, max_depth: int = 100) -> Tuple[bool, int]:
    if current_depth > max_depth:
        return False, 0

    if current_depth == 0:
        is_valid, _ = utils.validate_windows_path(path)
        if not is_valid:
            return False, 0

    success, items = navigation.list_directory(path)
    if not success:
        return False, 0

    total = 0
    for item in items:
        name = str(item["name"])
        if name.lower() in ['pagefile.sys', 'hiberfil.sys', 'swapfile.sys']:
            continue

        if item["type"] == TYPE_FILE:
            total += int(item.get("size", 0))
        elif item["type"] == TYPE_DIR:
            item_path = os.path.join(path, name)
            _, sub_total = count_bytes(item_path, current_depth + 1, max_depth)
            total += sub_total

    return True, total


def analyze_windows_file_types(path: str, current_depth: int = 0, max_depth: int = 100) -> Tuple[
    bool, Dict[str, Dict[str, Any]]]:
    if current_depth > max_depth:
        return False, {}

    if current_depth == 0:
        is_valid, _ = utils.validate_windows_path(path)
        if not is_valid:
            return False, {}

    success, items = navigation.list_directory(path)
    if not success:
        return False, {}

    stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"count": 0, "total_size": 0})

    for item in items:
        name = str(item["name"])
        if item["type"] == TYPE_FILE:
            ext = os.path.splitext(name)[1].lower()
            if ext == "":
                ext = "no_extension"

            stats[ext]["count"] += 1
            stats[ext]["total_size"] += int(item.get("size", 0))

        elif item["type"] == TYPE_DIR:
            item_path = os.path.join(path, name)
            _, sub_stats = analyze_windows_file_types(item_path, current_depth + 1, max_depth)

            for ext in sub_stats:
                stats[ext]["count"] += sub_stats[ext]["count"]
                stats[ext]["total_size"] += sub_stats[ext]["total_size"]

    return True, dict(stats)


def get_windows_file_attributes_stats(path: str) -> Dict[str, int]:
    stats = {"hidden": 0, "system": 0, "readonly": 0}

    def scan_folder(current_path: str, depth: int):
        if depth > 100:
            return

        success, items = navigation.list_directory(current_path)
        if not success:
            return

        for item in items:
            name = str(item["name"])
            item_path = os.path.join(current_path, name)

            if item["type"] == TYPE_FILE:
                if item.get("hidden"):
                    stats["hidden"] += 1
                if item.get("system"):
                    stats["system"] += 1

                try:
                    if not os.access(item_path, os.W_OK):
                        stats["readonly"] += 1
                except OSError:
                    pass

            elif item["type"] == TYPE_DIR:
                scan_folder(item_path, depth + 1)

    scan_folder(path, 0)
    return stats

def show_windows_directory_stats(path: str) -> bool:
    is_valid, error_msg = utils.validate_windows_path(path)
    if not is_valid:
        print(f"[-] Ошибка: {error_msg}")
        return False
    print(f"\n=== Статистика: {path} ===")

    files_count = count_files(path)[1]
    print(f"Общее количество файлов: {files_count}")

    total_size = count_bytes(path)[1]
    print(f"Общий размер: {utils.format_size(total_size)}")

    types_stats = analyze_windows_file_types(path)[1]
    print("\n[*] Топ-5 расширений:")

    sorted_items = sorted(types_stats.items(), key=lambda x: x[1]['count'], reverse=True)
    for ext, data in sorted_items[:5]:
        size_str = utils.format_size(data['total_size'])
        print(f"  {ext}: {data['count']} шт. ({size_str})")

    attr_stats = get_windows_file_attributes_stats(path)
    print(f"\n[*] Скрытых: {attr_stats['hidden']}")
    print(f"    Системных: {attr_stats['system']}")
    print(f"    Только для чтения: {attr_stats['readonly']}")

    return True
