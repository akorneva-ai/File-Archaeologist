import os
import platform
import sys

import utils
import navigation
import analysis
import search


def check_windows_environment() -> bool:
    """Проверка, что программа запущена в Windows"""
    if not utils.is_windows_os():
        print("[-] Эта программа предназначена для Windows")
        return False

    return True


def display_windows_banner() -> None:
    """Отображение баннера с информацией о Windows"""
    current_drive = navigation.get_current_drive()

    print("\n" + "=" * 68)
    print(" FILE ARCHAEOLOGIST — WINDOWS")
    print("=" * 68)
    print(f"  Диск: {current_drive}")
    print(f"  Версия Windows: {platform.version()}")
    print(f"  Компьютер: {platform.node()}")
    print("=" * 68)


def display_main_menu(current_path: str) -> None:
    """Отображение главного меню для Windows"""
    print("\n=== Главное меню ===")
    print(f"  Текущий путь: {current_path}")
    print()
    print("  1. Показать содержимое текущего каталога")
    print("  2. Анализ файловой системы")
    print("  3. Поиск")
    print("  4. Атрибуты файлов")
    print("  5. Перейти в родительский каталог")
    print("  6. Перейти в подкаталог")
    print("  0. Выход")


def handle_windows_navigation(command: str, current_path: str) -> str:
    """Обработка команд навигации в Windows"""

    match command:

        case "1":
            success, items = navigation.list_directory(current_path)

            if not success:
                print(f"[-] Не удалось открыть каталог: {current_path}")
                return current_path

            print(f"\n=== Содержимое: {current_path} ===")
            navigation.format_directory_output(items)

            return current_path

        case "5":
            new_path = navigation.move_up(current_path)

            if new_path == current_path:
                print("[!] Вы уже на верхнем уровне текущего диска")
            else:
                print(f"[+] Переход: {new_path}")

            return new_path

        case "6":
            target_dir = input("Имя подкаталога: ").strip()

            success, new_path = navigation.move_down(
                current_path,
                target_dir
            )

            if not success:
                print(f"[-] Не удалось перейти в подкаталог: {target_dir}")
                return current_path

            print(f"[+] Переход: {new_path}")

            return new_path

        case _:
            return current_path


def handle_windows_analysis(
        command: str,
        current_path: str
) -> None:
    """Обработка команд анализа Windows файловой системы"""

    match command:

        case "2":
            analysis.show_windows_directory_stats(current_path)

        case "4":
            stats = analysis.get_windows_file_attributes_stats(
                current_path
            )

            print(f"\n=== Атрибуты файлов: {current_path} ===")
            print(f"Скрытых: {stats['hidden']}")
            print(f"Системных: {stats['system']}")
            print(f"Только для чтения: {stats['readonly']}")


def handle_windows_search(
        command: str,
        current_path: str
) -> None:
    """Обработка команд поиска в Windows"""

    if command == "3":
        search.search_menu_handler(current_path)


def run_windows_command(
        command: str,
        current_path: str
) -> str:
    """Главный обработчик команд"""

    match command:

        # navigation
        case "1" | "5" | "6":
            return handle_windows_navigation(
                command,
                current_path
            )

        # analysis
        case "2" | "4":
            handle_windows_analysis(
                command,
                current_path
            )

            return current_path

        # search
        case "3":
            handle_windows_search(
                command,
                current_path
            )

            return current_path

        # выход
        case "0":
            return current_path

        case _:
            print("[-] Неизвестная команда")
            return current_path


def main() -> None:
    """Главная функция программы для Windows"""

    if not check_windows_environment():
        sys.exit(1)

    display_windows_banner()

    current_path = os.getcwd()

    try:

        while True:

            display_main_menu(current_path)

            command = input("\nВыбор: ").strip()

            if command == "0":
                print("\n[+] Работа программы завершена")
                break

            current_path = run_windows_command(
                command,
                current_path
            )

    except KeyboardInterrupt:
        print("\n\n[+] Работа программы прервана пользователем")

    except EOFError:
        print("\n\n[+] Ввод завершён")


if __name__ == "__main__":
    main()