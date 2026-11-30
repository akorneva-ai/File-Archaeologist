import ctypes
import os
import fnmatch
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Generator
import utils

SYSTEM_DIR_NAMES = frozenset({
    "$recycle.bin", "$windows.~bt", "$windows.~ws", "perflogs",
    "recovery", "system volume information", "windows",
})

TYPE_DIR = "dir"
TYPE_FILE = "file"
TYPE_LINK = "link"

TYPE_MARKS = {TYPE_DIR: "<DIR>", TYPE_LINK: "<LNK>", TYPE_FILE: "     "}

LINE_WIDTH = 68


def _path_key(path: Any) -> str:
    return os.path.normcase(os.path.abspath(str(path))).lower()


def _is_system_dir(path: str) -> bool:
    return os.path.basename(_path_key(path)) in SYSTEM_DIR_NAMES


def _safe_stat(path: str) -> Optional[os.stat_result]:
    try:
        return os.stat(path)
    except (OSError, ValueError):
        return None


def _get_attributes(path: str) -> int:
    get_attributes = getattr(utils, "get_windows_attributes", None)
    if get_attributes is None:
        return 0x2 if utils.is_hidden_windows_file(path) else 0
    return get_attributes(path)


def _is_system_file(path: str) -> bool:
    return bool(_get_attributes(path) & 0x4)


def _format_time(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")


def _item_type(path: str) -> str:
    if os.path.islink(path):
        return TYPE_LINK
    if os.path.isdir(path):
        return TYPE_DIR
    return TYPE_FILE


def get_current_drive() -> str:
    """Получение текущего диска Windows"""

    drive, _tail = os.path.splitdrive(os.getcwd())

    if drive:
        return drive.upper()

    return os.path.abspath(os.sep)


def list_available_drives() -> List[str]:
    """Получение списка доступных дисков Windows"""

    if not utils.is_windows_os():
        return [os.path.abspath(os.sep)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetLogicalDrives.restype = ctypes.c_uint32
    bitmask = kernel32.GetLogicalDrives()

    return [
        "{0}:".format(chr(ord("A") + bit))
        for bit in range(26)
        if bitmask & (1 << bit)
    ]


def list_directory(path: str) -> Tuple[bool, List[Dict[str, Any]]]:
    """Отображение содержимого каталога в Windows"""

    path = os.path.normpath(str(path))

    if not os.path.isdir(path):
        return False, []

    names = utils.safe_windows_listdir(path)

    items: List[Dict[str, Any]] = []

    for name in names:
        full_path = os.path.join(path, name)
        item_type = _item_type(full_path)
        stat_result = _safe_stat(full_path)

        size = 0
        modified = "-"
        if stat_result is not None:
            modified = _format_time(stat_result.st_mtime)
            if item_type != TYPE_DIR:
                size = stat_result.st_size

        items.append({
            "name": name,
            "type": item_type,
            "size": size,
            "modified": modified,
            "hidden": utils.is_hidden_windows_file(full_path),
            "system": _is_system_file(full_path),
        })

    items.sort(key=lambda item: (item["type"] == TYPE_FILE,
                                 item["name"].lower()))
    return True, items


def format_directory_output(items: List[Dict[str, Any]]) -> None:
    """Форматированный вывод содержимого каталога для Windows"""

    if not items:
        print("  (каталог пуст или недоступен)")
        return

    header_format = "  {0:<6}{1:>12}  {2:<17}{3}"
    print(header_format.format("Тип", "Размер", "Изменён", "Имя"))
    print("  " + "-" * LINE_WIDTH)

    total_dirs = 0
    total_files = 0
    total_bytes = 0

    for item in items:
        marks = ""
        if item["hidden"]:
            marks += " H"
        if item["system"]:
            marks += " S"

        size = ""
        if item["type"] != TYPE_DIR:
            size = utils.format_size(item["size"])

        print("  {0:<6}{1:>12}  {2:<17}{3}{4}".format(
            TYPE_MARKS.get(item["type"], "     "),
            size,
            item["modified"],
            item["name"],
            marks,
        ))

        if item["type"] == TYPE_DIR:
            total_dirs += 1
        else:
            total_files += 1
            total_bytes += item["size"]

    print("  " + "-" * LINE_WIDTH)
    print("  Папок: {0} | Файлов: {1} | Объём файлов: {2}".format(
        total_dirs, total_files, utils.format_size(total_bytes)))
    print("  Пометки: H - скрытый, S - системный")


def move_up(current_path: str) -> str:
    """Переход в родительский каталог в Windows"""

    current_path = os.path.normpath(str(current_path))

    if not os.path.isdir(current_path):
        return current_path

    parent_path = utils.get_parent_path(current_path)

    current_drive, _current_tail = os.path.splitdrive(current_path)
    parent_drive, _parent_tail = os.path.splitdrive(parent_path)

    if _path_key(current_drive) != _path_key(parent_drive):
        return current_path

    return parent_path


def move_down(current_path: str, target_dir: str) -> Tuple[bool, str]:
    """Переход в указанный подкаталог в Windows"""

    current_path = os.path.normpath(str(current_path))
    target_dir = str(target_dir).strip().strip('"')

    if not target_dir or target_dir in (".", ".."):
        return False, current_path

    target_drive, _target_tail = os.path.splitdrive(target_dir)
    if os.path.isabs(target_dir) or target_drive:
        return False, current_path

    separator_present = os.sep in target_dir
    if os.altsep:
        separator_present = separator_present or os.altsep in target_dir
    if separator_present:
        return False, current_path

    new_path = os.path.normpath(os.path.join(current_path, target_dir))

    if not os.path.isdir(new_path):
        return False, current_path

    if _path_key(os.path.dirname(new_path)) != _path_key(current_path):
        return False, current_path

    is_valid, _error = utils.validate_windows_path(new_path)
    if not is_valid:
        return False, current_path

    return True, new_path


def get_windows_special_folders() -> Dict[str, str]:
    """Получение путей к специальным папкам Windows"""

    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")

    folders = {
        "Home": home,
        "Desktop": os.path.join(home, "Desktop"),
        "Documents": os.path.join(home, "Documents"),
        "Downloads": os.path.join(home, "Downloads"),
        "Pictures": os.path.join(home, "Pictures"),
        "Music": os.path.join(home, "Music"),
        "Videos": os.path.join(home, "Videos"),
        "AppData": os.environ.get("APPDATA",
                                  os.path.join(home, "AppData", "Roaming")),
        "Temp": os.environ.get("TEMP",
                               os.path.join(home, "AppData", "Local", "Temp")),
        "Program Files": os.environ.get("ProgramFiles", r"C:\Program Files"),
        "Program Files (x86)": os.environ.get("ProgramFiles(x86)",
                                              r"C:\Program Files (x86)"),
        "Windows": os.environ.get("SystemRoot", r"C:\Windows"),
    }

    one_drive = os.environ.get("OneDrive") or os.environ.get("OneDriveConsumer")
    if one_drive:
        folders["OneDrive"] = one_drive

    return {name: path for name, path in folders.items()
if os.path.isdir(path)}

SKIP_TREE_DIRS = frozenset({
    "windows", "winsxs", "system32", "syswow64", "driverstore",
    "$recycle.bin", "system volume information", "recovery", "perflogs",
    "node_modules", "appdata", "programdata",
})

MAX_TREE_DEPTH = 10

TYPE_TREE_DIR = "directory"
TYPE_TREE_FILE = "file"
TYPE_TREE_LINK = "link"


def _tree_name(path: str) -> str:
    return os.path.basename(path.rstrip("\\/")) or path


def _is_skipped_dir(path: str) -> bool:
    return os.path.basename(_path_key(path)) in SKIP_TREE_DIRS


def _empty_tree_node(name: str, node_type: str, path: str,
                     depth: int) -> Dict[str, Any]:
    return {
        "name": name,
        "type": node_type,
        "path": path,
        "depth": depth,
        "children": [],
        "truncated": False,
    }


def _build_tree(path: str, depth: int, max_depth: int,
                visited: set) -> Dict[str, Any]:
    path = os.path.normpath(path)
    node = _empty_tree_node(_tree_name(path), TYPE_TREE_DIR, path, depth)
    key = _path_key(path)

    if depth >= max_depth:
        node["truncated"] = True
        return node

    if key in visited:
        node["truncated"] = True
        node["cycle"] = True
        return node

    if depth > 0 and _is_skipped_dir(path):
        node["truncated"] = True
        node["skipped"] = True
        return node

    visited.add(key)

    success, items = list_directory(path)

    if not success:
        node["truncated"] = True
        return node

    for item in items:
        child_path = os.path.join(path, item["name"])
        child_name = str(item["name"])

        if item["type"] == TYPE_DIR:
            node["children"].append(
                _build_tree(child_path, depth + 1, max_depth, visited)
            )
        elif item["type"] == TYPE_LINK:
            node["children"].append(
                _empty_tree_node(child_name, TYPE_TREE_LINK,
                                 child_path, depth + 1)
            )
        else:
            child = _empty_tree_node(child_name, TYPE_TREE_FILE,
                                     child_path, depth + 1)
            child["size"] = int(item.get("size", 0))
            node["children"].append(child)

    return node


def build_windows_tree_recursive(
        path: Any,
        depth: int = 0,
        max_depth: int = 5,
        visited: Optional[set] = None
) -> Dict[str, Any]:
    """Рекурсивное построение дерева каталогов Windows с визуализацией"""

    if visited is None:
        visited = set()

    if max_depth < 0:
        raise ValueError("max_depth не может быть отрицательным")

    return _build_tree(str(path), depth, max_depth, visited)


def _render_tree(node: Dict[str, Any], prefix: str,
                 child_prefix: str, lines: List[str]) -> None:
    lines.append(prefix + str(node.get("name", "")))

    children = node.get("children", [])

    for index, child in enumerate(children):
        is_last = index == len(children) - 1
        connector = "└── " if is_last else "├── "
        next_prefix = child_prefix + ("    " if is_last else "│   ")
        _render_tree(child, child_prefix + connector, next_prefix, lines)


def format_windows_tree(tree: Dict[str, Any]) -> List[str]:
    """Текстовое представление дерева каталогов для печати"""

    lines: List[str] = []
    _render_tree(tree, "", "", lines)
    return lines


def print_windows_tree(tree: Dict[str, Any]) -> None:
    """Печать дерева каталогов в консоль"""

    for line in format_windows_tree(tree):
        print(line)


def _explore(path: str, history: List[str], visited: set,
             depth: int) -> Generator[Tuple[str, List[str]], None, None]:
    path = os.path.normpath(path)
    key = _path_key(path)

    if key in visited or depth > MAX_TREE_DEPTH:
        return

    visited.add(key)
    history.append(path)

    yield path, list(history)

    success, items = list_directory(path)

    if success:
        for item in items:
            if item["type"] != TYPE_DIR:
                continue

            child_path = os.path.join(path, item["name"])

            if _is_skipped_dir(child_path):
                continue

            yield from _explore(child_path, history, visited, depth + 1)

    history.pop()


def recursive_path_explorer(
        start_path: str,
        history: Optional[List[str]] = None
) -> Generator[Tuple[str, List[str]], None, None]:
    """Рекурсивный генератор навигации с сохранением истории посещений"""

    visited = set()

    if history is None:
        history = []
    else:
        history = [os.path.normpath(str(path)) for path in history]
        visited = {_path_key(path) for path in history}

    yield from _explore(str(start_path), history, visited, 0)


def _structure_type(item: Dict[str, Any]) -> str:
    if item["type"] == TYPE_LINK:
        return "LINK"
    if item["type"] == TYPE_DIR:
        return "DIR"
    if item.get("system"):
        return "SYSTEM"
    if item.get("hidden"):
        return "HIDDEN"
    return "FILE"


def _matches_pattern(name: str, pattern: str) -> bool:
    if pattern in ("", "*"):
        return True
    return fnmatch.fnmatch(name.lower(), pattern.lower())


def analyze_windows_structure_recursive(
        path: str,
        pattern: str = "*",
        level: int = 0,
        visited: Optional[set] = None
) -> List[Tuple[int, str, str]]:
    """Рекурсивный анализ структуры каталогов с поиском по шаблонам"""

    path = os.path.normpath(str(path))
    records: List[Tuple[int, str, str]] = []
    _collect_structure(path, pattern, level, visited if visited else set(),
                       records)
    return records


def _collect_structure(
        path: str,
        pattern: str,
        level: int,
        visited: set,
        records: List[Tuple[int, str, str]]
) -> None:
    key = _path_key(path)

    if key in visited or level > MAX_TREE_DEPTH:
        return

    visited.add(key)

    success, items = list_directory(path)

    if not success:
        return

    for item in items:
        child_path = os.path.join(path, str(item["name"]))
        item_type = _structure_type(item)

        if item_type == "DIR":
            records.append((level, item_type, child_path))

            skip = _is_skipped_dir(child_path) or _is_system_dir(child_path)

            if not skip:
                _collect_structure(child_path, pattern, level + 1,
                                   visited, records)
            continue

        if _matches_pattern(str(item["name"]), pattern):
            records.append((level, item_type, child_path))