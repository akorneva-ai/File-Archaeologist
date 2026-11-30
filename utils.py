import os
import platform
from pathlib import Path, PureWindowsPath
from typing import Union, List, Tuple, Dict, Any
import ctypes
import ntpath
import re

PathString = Union[str, Path]

MAX_WINDOWS_PATH = 260
MAX_RECURSION_DEPTH = 64
LONG_PATH_PREFIX = "\\\\?\\"
UNC_LONG_PATH_PREFIX = "\\\\?\\UNC\\"

FORBIDDEN_CHARS = frozenset('/:*?"<>|')
FORBIDDEN_SEGMENT_CHARS = frozenset('<>:"|?*')
RESERVED_NAMES = frozenset({
    "con", "prn", "aux", "nul", "clock$",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})

FILE_ATTRIBUTE_READONLY = 0x1
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF


def is_windows_os() -> bool:
    """Проверка что программа запущена на Windows"""

    os_name = platform.system()
    if os_name == 'Windows':
        return True
    else:
        return False


def validate_windows_path(path: PathString) -> Tuple[bool, str]:
    """Проверка корректности Windows пути"""

    list_error = []
    error = ""
    not_prohibited_characters = True
    exists = True
    length_path = True
    prohibited_characters = ["/", ":", "*", "?", '"', "<", ">", "|"]

    if not isinstance(path, (Path, str)):
        return False, "некорректный тип пути"

    path_string = str(path)

    drive, tail = os.path.splitdrive(path_string)

    if len(path_string) > 260:
        length_path = False
        error = "слишком длинный путь"
        list_error.append(error)

    for ch in prohibited_characters:
        if ch in tail:
            not_prohibited_characters = False

    if not not_prohibited_characters:
        error = "путь с файлом содержит недопустимые символы"
        list_error.append(error)

    if drive:
        if len(drive) != 2 or not drive[0].isalpha() or drive[1] != ":":
                error = "путь с файлом содержит недопустимые символы"
                not_prohibited_characters = False
                list_error.append(error)

    if not os.path.exists(path):
        exists = False
        error = "путь не найден"
        list_error.append(error)

    valid = not_prohibited_characters and length_path and exists

    return valid, "; ".join(list_error)


def format_size(size_bytes: int) -> str:
    """Форматирование размера файла в читаемом виде для Windows"""

    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes >= 1024:
        size = round((size_bytes / 1024), 1)

        if size < 1024:
            return f"{size} KB"
        else:
            size = round((size / 1024), 1)

            if size < 1024:
                return f"{size} MB"
            else:
                return f"{round((size / 1024), 1)} GB"


def get_parent_path(path: PathString) -> str:
    """Получение родительского каталога с учетом Windows путей"""

    drive, tail = os.path.splitdrive(path)

    if path == drive:
        return path
    else:
        return os.path.dirname(path)

def safe_windows_listdir(path: PathString) -> List[str]:
    """Безопасное получение содержимого каталога в Windows"""

    try:
        return os.listdir(path)
    except FileNotFoundError:
        return []
    except PermissionError:
        return []
    except OSError:
        return []


def is_hidden_windows_file(path: PathString) -> bool:
    """Проверка является ли файл скрытым в Windows"""

    kernel32 = ctypes.windll.kernel32
    get_file_attributes = kernel32.GetFileAttributesW

    path = str(path)

    attributes = get_file_attributes(path)

    if attributes == 0xFFFFFFFF or attributes == -1:
        return False

    if attributes & 2 == 0:
        return False
    else:
        return True


def get_windows_attributes(path: PathString) -> int:
    """Получение битовой маски атрибутов файла Windows"""

    windll = getattr(ctypes, "windll", None)

    if windll is None:
        return 0

    get_file_attributes = windll.kernel32.GetFileAttributesW
    get_file_attributes.argtypes = [ctypes.c_wchar_p]
    get_file_attributes.restype = ctypes.c_uint32

    attributes = get_file_attributes(str(path))

    if attributes == INVALID_FILE_ATTRIBUTES:
        return 0

    return int(attributes)


def _has_attribute(path: PathString, flag: int) -> bool:
    return bool(get_windows_attributes(path) & flag)


def is_system_windows_file(path: PathString) -> bool:
    """Проверка системного атрибута файла Windows"""

    return _has_attribute(path, FILE_ATTRIBUTE_SYSTEM)


def is_readonly_windows_file(path: PathString) -> bool:
    """Проверка атрибута 'только для чтения' Windows"""

    return _has_attribute(path, FILE_ATTRIBUTE_READONLY)


def is_reparse_point_windows(path: PathString) -> bool:
    """Проверка что путь является точкой повторной обработки Windows"""

    if _has_attribute(path, FILE_ATTRIBUTE_REPARSE_POINT):
        return True

    try:
        if os.path.islink(str(path)):
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None and isjunction(str(path)):
            return True
    except (OSError, ValueError):
        return False

    return False


def _normalize_prefix(path_string: str) -> str:
    if path_string.startswith(UNC_LONG_PATH_PREFIX):
        return "\\\\" + path_string[len(UNC_LONG_PATH_PREFIX):]
    if path_string.startswith(LONG_PATH_PREFIX):
        return path_string[len(LONG_PATH_PREFIX):]
    return path_string


def _split_segments(path_string: str) -> Tuple[str, List[str]]:
    pure_path = PureWindowsPath(_normalize_prefix(path_string))
    drive = str(pure_path.drive)
    segments = [
        part for part in pure_path.parts
        if part not in ("\\", "/") and part != drive
    ]
    return drive, segments


def _segment_problems(segment: str) -> List[str]:
    problems: List[str] = []

    if segment in ("", ".", ".."):
        return problems

    if not segment.strip():
        return [f"сегмент '{segment}' состоит из пробелов"]

    for char in segment:
        if char in FORBIDDEN_SEGMENT_CHARS:
            problems.append(f"сегмент '{segment}' содержит '{char}'")
            break

    if any(ord(char) < 32 for char in segment):
        problems.append(f"сегмент '{segment}' содержит управляющие символы")

    if segment[-1] in (" ", "."):
        problems.append(f"сегмент '{segment}' оканчивается пробелом или точкой")

    if segment.split(".")[0].lower() in RESERVED_NAMES:
        problems.append(f"сегмент '{segment}' использует имя устройства Windows")

    return problems


def _path_level_problems(path_string: str) -> List[str]:
    problems: List[str] = []

    if len(path_string) > MAX_WINDOWS_PATH:
        problems.append(
            f"длина пути {len(path_string)} превышает {MAX_WINDOWS_PATH}"
        )

    if not path_string.strip():
        problems.append("путь состоит из пробелов")
        return problems

    drive, segments = _split_segments(path_string)

    if drive and not drive.startswith("\\\\"):
        if re.fullmatch(r"[A-Za-z]:", drive) is None:
            problems.append(f"некорректный диск '{drive}'")

    if not drive and path_string.startswith("\\"):
        problems.append("путь от корня без указания диска")

    for segment in segments:
        for problem in _segment_problems(segment):
            if problem not in problems:
                problems.append(problem)

    return problems


def _has_parent(path_string: str) -> bool:
    pure_path = PureWindowsPath(path_string)
    return pure_path.parent != pure_path


def validate_windows_path_recursive(
        path: PathString,
        depth: int = 0
) -> Tuple[bool, List[str]]:
    """Рекурсивная проверка пути и всех его родительских каталогов"""

    if depth > MAX_RECURSION_DEPTH:
        return False, ["превышена максимальная глубина проверки пути"]

    if isinstance(path, Path):
        path_string = str(path)
    elif isinstance(path, str):
        path_string = path
    else:
        return False, ["некорректный тип пути"]

    if not path_string.strip():
        return False, ["пустой путь"]

    problems = _path_level_problems(path_string)

    if not _has_parent(path_string):
        return (not problems), problems

    parent = str(PureWindowsPath(path_string).parent)
    _, parent_problems = validate_windows_path_recursive(parent, depth + 1)

    for problem in parent_problems:
        if problem not in problems:
            problems.append(problem)

    return (not problems), problems


def _empty_extension_node(depth: int) -> Dict[str, int]:
    return {"count": 0, "size": 0, "max_depth": depth}


def _merge_extensions(
        target: Dict[str, Dict[str, int]],
        source: Dict[str, Dict[str, int]],
        level: int
) -> None:
    for extension, info in source.items():
        node = target.setdefault(extension, _empty_extension_node(level))
        node["count"] += info["count"]
        node["size"] += info["size"]
        node["max_depth"] = max(node["max_depth"], info["max_depth"])


def _collect_metadata(
        path: str,
        depth: int,
        max_depth: int,
        visited: set
) -> Dict[str, Any]:
    key = os.path.normcase(os.path.abspath(path))
    name = os.path.basename(path.rstrip("\\/")) or path

    metadata: Dict[str, Any] = {
        "name": name,
        "path": path,
        "depth": depth,
        "type": "directory",
        "hidden": is_hidden_windows_file(path),
        "system": is_system_windows_file(path),
        "readonly": is_readonly_windows_file(path),
        "files": 0,
        "directories": 0,
        "size": 0,
        "extensions": {},
        "children": [],
        "truncated": False,
    }

    if key in visited or depth >= max_depth:
        metadata["truncated"] = True
        return metadata

    visited.add(key)

    for entry in safe_windows_listdir(path):
        full_path = os.path.join(path, entry)

        if is_reparse_point_windows(full_path):
            metadata["children"].append({
                "name": entry,
                "path": full_path,
                "depth": depth + 1,
                "type": "link",
            })
            continue

        if os.path.isdir(full_path):
            child = _collect_metadata(full_path, depth + 1, max_depth, visited)
            metadata["children"].append(child)
            metadata["directories"] += 1 + child["directories"]
            metadata["files"] += child["files"]
            metadata["size"] += child["size"]
            _merge_extensions(metadata["extensions"], child["extensions"],
                              depth + 1)
            continue

        try:
            size = os.path.getsize(full_path)
        except OSError:
            size = 0

        extension = os.path.splitext(entry)[1].lower()
        node = metadata["extensions"].setdefault(
            extension,
            _empty_extension_node(depth + 1)
        )
        node["count"] += 1
        node["size"] += size
        node["max_depth"] = max(node["max_depth"], depth + 1)

        metadata["files"] += 1
        metadata["size"] += size
        metadata["children"].append({
            "name": entry,
            "path": full_path,
            "depth": depth + 1,
            "type": "file",
            "size": size,
            "hidden": is_hidden_windows_file(full_path),
            "system": is_system_windows_file(full_path),
            "readonly": is_readonly_windows_file(full_path),
        })

    return metadata


def collect_windows_metadata_recursive(
        path: PathString,
        max_depth: int = 10
) -> Dict[str, Any]:
    """Рекурсивный сбор метаданных файловой системы Windows"""

    if not isinstance(path, (str, Path)):
        raise TypeError("путь должен быть строкой или Path")

    if max_depth < 0:
        raise ValueError("max_depth не может быть отрицательным")

    return _collect_metadata(str(path), 0, max_depth, set())


def _is_unc_path(path_string: str) -> bool:
    return path_string.startswith("\\\\") and not path_string.startswith(
        LONG_PATH_PREFIX
    )


def _to_long_path(path_string: str, prefix: str) -> str:
    if _is_unc_path(path_string):
        return UNC_LONG_PATH_PREFIX + path_string.lstrip("\\")
    return prefix + path_string


def _resolve_long_path(path_string: str, prefix: str, depth: int) -> str:
    if len(path_string) > MAX_WINDOWS_PATH:
        return _to_long_path(path_string, prefix)

    parent = ntpath.dirname(path_string)

    if not parent or parent == path_string:
        return path_string

    if depth >= MAX_RECURSION_DEPTH:
        return path_string

    resolved_parent = _resolve_long_path(parent, prefix, depth + 1)

    if resolved_parent == parent:
        return path_string

    relative = path_string[len(parent):].lstrip("\\")
    return ntpath.join(resolved_parent, relative)


def resolve_long_paths_recursive(
        path: PathString,
        prefix: str = "\\\\?\\"
) -> str:
    """Рекурсивное преобразование длинных путей Windows с поддержкой UNC"""

    path_string = str(path).strip()

    if not path_string:
        return path_string

    if path_string.startswith(LONG_PATH_PREFIX) or path_string.startswith(
            UNC_LONG_PATH_PREFIX):
        return path_string

    return _resolve_long_path(path_string, prefix, 0)
