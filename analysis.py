import os
import hashlib
import re
from collections import defaultdict
from datetime import datetime
from typing import Dict, Any, List, Tuple, Set, Callable, Optional

import utils
import navigation

TYPE_DIR = "dir"
TYPE_FILE = "file"
TYPE_LINK = "link"


def _count_items_recursive(
    items: List[Dict[str, Any]],
    index: int,
    path: str,
    current_depth: int,
    max_depth: int
) -> int:
    if index >= len(items):
        return 0

    item = items[index]
    total = 0

    if item["type"] == TYPE_FILE:
        total = 1
    elif item["type"] == TYPE_DIR:
        folder_name = str(item["name"])
        folder_path = os.path.join(path, folder_name)
        success_sub, sub_count = count_files(
            folder_path, current_depth + 1, max_depth
        )
        if success_sub:
            total = sub_count

    return total + _count_items_recursive(
        items, index + 1, path, current_depth, max_depth
    )


def count_files(
    path: str,
    current_depth: int = 0,
    max_depth: int = 100
) -> Tuple[bool, int]:
    if current_depth > max_depth:
        return False, 0

    if current_depth == 0:
        is_valid, errors = utils.validate_windows_path_recursive(path)
        if not is_valid:
            return False, 0

    success, items = navigation.list_directory(path)
    if not success:
        return False, 0

    total = _count_items_recursive(
        items, 0, path, current_depth, max_depth
    )
    return True, total


def _sum_bytes_recursive(
    items: List[Dict[str, Any]],
    index: int,
    path: str,
    current_depth: int,
    max_depth: int
) -> int:
    if index >= len(items):
        return 0

    item = items[index]
    total = 0

    item_name = str(item["name"]).lower()
    if item_name not in ['pagefile.sys', 'hiberfil.sys', 'swapfile.sys']:
        if item["type"] == TYPE_FILE:
            total = int(item.get("size", 0))
        elif item["type"] == TYPE_DIR:
            folder_path = os.path.join(path, str(item["name"]))
            success_sub, sub_bytes = count_bytes(
                folder_path, current_depth + 1, max_depth
            )
            if success_sub:
                total = sub_bytes

    return total + _sum_bytes_recursive(
        items, index + 1, path, current_depth, max_depth
    )


def count_bytes(
    path: str,
    current_depth: int = 0,
    max_depth: int = 100
) -> Tuple[bool, int]:
    if current_depth > max_depth:
        return False, 0

    if current_depth == 0:
        is_valid, errors = utils.validate_windows_path_recursive(path)
        if not is_valid:
            return False, 0

    success, items = navigation.list_directory(path)
    if not success:
        return False, 0

    total = _sum_bytes_recursive(
        items, 0, path, current_depth, max_depth
    )
    return True, total


def _collect_types_recursive(
    items: List[Dict[str, Any]],
    index: int,
    path: str,
    stats: Dict[str, Dict[str, Any]],
    current_depth: int,
    max_depth: int
) -> None:
    if index >= len(items):
        return

    item = items[index]

    if item["type"] == TYPE_FILE:
        file_name = str(item["name"])
        extension = os.path.splitext(file_name)[1].lower()
        if extension == "":
            extension = "no_extension"
        stats[extension]["count"] += 1
        stats[extension]["total_size"] += int(item.get("size", 0))

    elif item["type"] == TYPE_DIR:
        folder_path = os.path.join(path, str(item["name"]))
        success_sub, sub_stats = analyze_windows_file_types(
            folder_path, current_depth + 1, max_depth
        )
        if success_sub:
            for ext in sub_stats:
                stats[ext]["count"] += sub_stats[ext]["count"]
                stats[ext]["total_size"] += sub_stats[ext]["total_size"]

    _collect_types_recursive(
        items, index + 1, path, stats, current_depth, max_depth
    )


def analyze_windows_file_types(
    path: str,
    current_depth: int = 0,
    max_depth: int = 100
) -> Tuple[bool, Dict[str, Dict[str, Any]]]:
    if current_depth > max_depth:
        return False, {}

    if current_depth == 0:
        is_valid, errors = utils.validate_windows_path_recursive(path)
        if not is_valid:
            return False, {}

    success, items = navigation.list_directory(path)
    if not success:
        return False, {}

    stats = defaultdict(lambda: {"count": 0, "total_size": 0})
    _collect_types_recursive(
        items, 0, path, stats, current_depth, max_depth
    )
    return True, dict(stats)


def _scan_attributes_recursive(
    items: List[Dict[str, Any]],
    index: int,
    current_path: str,
    stats: Dict[str, int],
    depth: int
) -> None:
    if index >= len(items) or depth > 100:
        return

    item = items[index]

    if item["type"] == TYPE_FILE:
        full_path = os.path.join(current_path, str(item["name"]))
        if utils.is_hidden_windows_file(full_path):
            stats["hidden"] += 1
        if utils.is_system_windows_file(full_path):
            stats["system"] += 1
        if utils.is_readonly_windows_file(full_path):
            stats["readonly"] += 1

    elif item["type"] == TYPE_DIR:
        folder_path = os.path.join(current_path, str(item["name"]))
        success_sub, sub_items = navigation.list_directory(folder_path)
        if success_sub:
            _scan_attributes_recursive(
                sub_items, 0, folder_path, stats, depth + 1
            )

    _scan_attributes_recursive(
        items, index + 1, current_path, stats, depth
    )


def get_windows_file_attributes_stats(path: str) -> Dict[str, int]:
    stats = {"hidden": 0, "system": 0, "readonly": 0}
    success, items = navigation.list_directory(path)
    if success:
        _scan_attributes_recursive(items, 0, path, stats, 0)
    return stats


def _hash_candidates_recursive(
    items: List[Dict[str, Any]],
    index: int,
    current_path: str,
    size_map: Dict[int, List[str]],
    visited: Set[str],
    current_depth: int,
    max_depth: int
) -> None:
    if index >= len(items):
        return

    item = items[index]
    item_type = item["type"]

    if item_type == TYPE_FILE:
        file_size = int(item.get("size", 0))
        if file_size > 0:
            full_path = os.path.join(current_path, str(item["name"]))
            size_map[file_size].append(full_path)
    elif item_type == TYPE_DIR:
        folder_path = os.path.join(current_path, str(item["name"]))
        if current_depth + 1 <= max_depth:
            real_path = os.path.normcase(os.path.realpath(folder_path))
            if real_path not in visited:
                visited.add(real_path)
                success_sub, sub_items = navigation.list_directory(folder_path)
                if success_sub:
                    _hash_candidates_recursive(
                        sub_items, 0, folder_path, size_map, visited,
                        current_depth + 1, max_depth
                    )

    _hash_candidates_recursive(
        items, index + 1, current_path, size_map, visited,
        current_depth, max_depth
    )


def find_duplicate_files_recursive(
    path: str,
    checksum_func: Optional[Callable[[str], Optional[str]]] = None,
    visited: Optional[Set[str]] = None,
    current_depth: int = 0,
    max_depth: int = 100
) -> Dict[str, List[str]]:
    safe_visited: Set[str] = visited if visited is not None else set()

    if checksum_func is None:
        def calculate_hash(file_path):
            hasher = hashlib.sha256()
            try:
                file = open(file_path, 'rb')
                while True:
                    chunk = file.read(1024 * 1024)
                    if not chunk:
                        break
                    hasher.update(chunk)
                file.close()
                return hasher.hexdigest()
            except OSError:
                return None

        get_hash = calculate_hash
    else:
        get_hash = checksum_func

    size_map = defaultdict(list)
    real_path = os.path.normcase(os.path.realpath(path))
    safe_visited.add(real_path)
    success, items = navigation.list_directory(path)
    if success:
        _hash_candidates_recursive(
            items, 0, path, size_map, safe_visited, current_depth, max_depth
        )

    hash_map = defaultdict(list)
    for size in size_map:
        files_with_same_size = size_map[size]
        if len(files_with_same_size) > 1:
            for filepath in files_with_same_size:
                file_hash = get_hash(filepath)
                if file_hash is not None:
                    hash_map[file_hash].append(filepath)

    result = {}
    for h in hash_map:
        if len(hash_map[h]) > 1:
            result[h] = hash_map[h]

    return result


def _analyze_deps_recursive(
    items: List[Dict[str, Any]],
    index: int,
    root_path: str,
    target_extensions: List[str],
    dependency_tree: Dict[str, List[str]],
    stack: List[str],
    current_depth: int,
    max_depth: int
) -> None:
    if index >= len(items) or current_depth > max_depth:
        return

    item = items[index]
    item_name = str(item["name"])
    item_path = os.path.join(root_path, item_name)

    if item["type"] == TYPE_FILE:
        ext = os.path.splitext(item_name)[1].lower()
        if ext in target_extensions:
            if item_path not in stack:
                dependencies = []
                try:
                    file = open(item_path, 'r', encoding='utf-8',
                                errors='ignore')
                    text = file.read()
                    file.close()
                    lines = text.split('\n')
                    for line in lines:
                        match = re.search(
                            r'#\s*include\s*[<"]([\w.-]+)[">]', line
                        )
                        if match:
                            dependencies.append(match.group(1))
                except (OSError, UnicodeDecodeError):
                    pass
                dependency_tree[item_path] = list(set(dependencies))
                stack.append(item_path)
                success_sub, sub_items = navigation.list_directory(
                    item_path
                )
                if success_sub:
                    _analyze_deps_recursive(
                        sub_items, 0, item_path, target_extensions,
                        dependency_tree, stack, current_depth + 1, max_depth
                    )
                stack.pop()

    elif item["type"] == TYPE_DIR:
        success_sub, sub_items = navigation.list_directory(item_path)
        if success_sub:
            _analyze_deps_recursive(
                sub_items, 0, item_path, target_extensions,
                dependency_tree, stack, current_depth + 1, max_depth
            )

    _analyze_deps_recursive(
        items, index + 1, root_path, target_extensions,
        dependency_tree, stack, current_depth, max_depth
    )


def analyze_file_dependencies_recursive(
    root_path: str,
    target_extensions: Optional[List[str]] = None,
    dependency_tree: Optional[Dict[str, List[str]]] = None,
    current_depth: int = 0,
    max_depth: int = 100,
    stack: Optional[List[str]] = None
) -> Dict[str, List[str]]:
    safe_tree: Dict[str, List[str]] = (
        dependency_tree if dependency_tree is not None else {}
    )
    safe_exts: List[str] = (
        target_extensions if target_extensions is not None
        else ['.h', '.hpp', '.cpp', '.c']
    )
    safe_stack: List[str] = stack if stack is not None else []

    success, items = navigation.list_directory(root_path)
    if not success:
        return safe_tree

    _analyze_deps_recursive(
        items, 0, root_path, safe_exts,
        safe_tree, safe_stack, current_depth, max_depth
    )
    return safe_tree


def _collect_growth_recursive(
    items: List[Dict[str, Any]],
    index: int,
    path: str,
    growth_data: Dict[int, List[int]],
    limit_time: float,
    current_depth: int,
    max_depth: int
) -> None:
    if index >= len(items) or current_depth > max_depth:
        return

    item = items[index]

    if item["type"] == TYPE_FILE:
        item_path = os.path.join(path, str(item["name"]))
        try:
            file_stat = os.stat(item_path)
            if file_stat.st_mtime >= limit_time:
                day_number = int(file_stat.st_mtime // 86400)
                growth_data[day_number].append(file_stat.st_size)
        except OSError:
            pass

    elif item["type"] == TYPE_DIR:
        folder_path = os.path.join(path, str(item["name"]))
        success_sub, sub_items = navigation.list_directory(folder_path)
        if success_sub:
            _collect_growth_recursive(
                sub_items, 0, folder_path, growth_data, limit_time,
                current_depth + 1, max_depth
            )

    _collect_growth_recursive(
        items, index + 1, path, growth_data, limit_time,
        current_depth, max_depth
    )


def predict_storage_growth_recursive(
    path: str,
    days_back: int = 30,
    growth_data: Optional[Dict[int, List[int]]] = None,
    current_depth: int = 0,
    max_depth: int = 100
) -> Dict[str, float]:
    safe_data: Dict[int, List[int]] = (
        growth_data if growth_data is not None else defaultdict(list)
    )

    if current_depth > max_depth:
        return {}

    now_time = datetime.now().timestamp()
    limit_time = now_time - (days_back * 24 * 3600)

    success, items = navigation.list_directory(path)
    if not success:
        return {}

    _collect_growth_recursive(
        items, 0, path, safe_data, limit_time, current_depth, max_depth
    )

    result = {}
    days = sorted(safe_data.keys())

    if len(days) >= 2:
        x = []
        y = []
        for i in range(len(days)):
            x.append(i)
            y.append(sum(safe_data[days[i]]))

        n = len(x)
        sum_x = sum(x)
        sum_y = sum(y)

        sum_xy = 0
        for i in range(n):
            sum_xy += x[i] * y[i]

        sum_x2 = 0
        for i in range(n):
            sum_x2 += x[i] * x[i]

        bottom = (n * sum_x2 - sum_x * sum_x)
        if bottom != 0:
            slope = (n * sum_xy - sum_x * sum_y) / bottom
            mb_per_day = slope / (1024 * 1024)
            result[path] = round(mb_per_day, 4)

    for item in items:
        if item["type"] == TYPE_DIR:
            folder_path = os.path.join(path, str(item["name"]))
            sub_result = predict_storage_growth_recursive(
                folder_path, days_back, None, current_depth + 1, max_depth
            )
            result.update(sub_result)

    return result


def _collect_largest_recursive(
    structure: List[Tuple[int, str, str]],
    index: int,
    files_list: List[Tuple[str, int]]
) -> None:
    if index >= len(structure):
        return

    level, item_type, item_path = structure[index]

    if item_type in ("FILE", "SYSTEM", "HIDDEN"):
        try:
            size = os.path.getsize(item_path)
            files_list.append((item_path, size))
        except OSError:
            pass

    _collect_largest_recursive(structure, index + 1, files_list)


def show_windows_directory_stats(path: str) -> bool:
    is_valid, errors = utils.validate_windows_path_recursive(path)
    if not is_valid:
        error_text = "; ".join(errors)
        print("Error: " + error_text)
        return False

    print("\n=== Statistics: " + path + " ===")

    success, files_count = count_files(path)
    print("\n[1] Total files: " + str(files_count))

    success, total_size = count_bytes(path)
    print("[2] Total size: " + utils.format_size(total_size))

    success, types_stats = analyze_windows_file_types(path)
    print("\n[3] File types distribution:")

    sorted_list = sorted(
        types_stats.items(),
        key=lambda x: x[1]['count'],
        reverse=True
    )
    for ext, data in sorted_list:
        size_str = utils.format_size(data['total_size'])
        count_str = str(data['count'])
        print("    " + ext + ": " + count_str + " items (" + size_str + ")")

    attr_stats = get_windows_file_attributes_stats(path)
    print("\n[4] Attributes statistics:")
    print("    Hidden: " + str(attr_stats['hidden']))
    print("    System: " + str(attr_stats['system']))
    print("    Read only: " + str(attr_stats['readonly']))

    print("\n[5] Largest files:")

    structure = navigation.analyze_windows_structure_recursive(path)
    files_list = []
    _collect_largest_recursive(structure, 0, files_list)

    files_list.sort(key=lambda x: x[1], reverse=True)

    if len(files_list) == 0:
        print("    No files found.")
    else:
        for file_path, size in files_list:
            size_str = utils.format_size(size)
            print("    " + size_str + " - " + file_path)

    return True
