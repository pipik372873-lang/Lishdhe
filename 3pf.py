import flet as ft
import urllib.request
import urllib.error
import zipfile
import re
import threading
import xml.etree.ElementTree as ET
from html.parser import HTMLParser


class CodeHTMLAnalyzer(HTMLParser):
    def __init__(self):
        super().__init__()
        self.has_title = False
        self.has_description = False
        self.has_viewport = False
        self.h1_count = 0
        self.imgs_without_alt = 0
        self.empty_links = 0
        self.inline_scripts = 0

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag == "title":
            self.has_title = True
        elif tag == "meta":
            name = attrs_dict.get("name", "").lower()
            if name == "description" and attrs_dict.get("content", "").strip():
                self.has_description = True
            elif name == "viewport":
                self.has_viewport = True
        elif tag == "h1":
            self.h1_count += 1
        elif tag == "img":
            if not attrs_dict.get("alt", "").strip():
                self.imgs_without_alt += 1
        elif tag == "a":
            href = attrs_dict.get("href", "").strip()
            if not href or href == "#":
                self.empty_links += 1
        elif tag == "script":
            if "src" not in attrs_dict:
                self.inline_scripts += 1


def analyze_website_code(url: str):
    issues = []
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if url.startswith("http://"):
        issues.append((
            "Безопасность",
            "Критично",
            "Используется небезопасный HTTP",
            "Сайт работает без шифрования (HTTPS). Браузеры помечают такие страницы как небезопасные."
        ))

    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; 3pf-CodeAuditor/1.0)"}
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            headers = dict(response.headers)
            html_bytes = response.read()
            html_text = html_bytes.decode("utf-8", errors="ignore")

            # Проверка заголовков безопасности
            if "Content-Security-Policy" not in headers:
                issues.append((
                    "Безопасность / Заголовки",
                    "Важно",
                    "Отсутствует заголовок Content-Security-Policy (CSP)",
                    "Без CSP повышается риск XSS-атак при внедрении сторонних скриптов."
                ))
            if "X-Frame-Options" not in headers:
                issues.append((
                    "Безопасность / Заголовки",
                    "Совет",
                    "Не задан X-Frame-Options",
                    "Страницу можно встроить в чужой iframe (риск кликджекинга)."
                ))

            # Парсинг HTML-кода
            parser = CodeHTMLAnalyzer()
            parser.feed(html_text)

            if not parser.has_title:
                issues.append((
                    "HTML / SEO",
                    "Критично",
                    "Отсутствует тег <title>",
                    "В коде страницы не найден заголовок документа."
                ))
            if not parser.has_description:
                issues.append((
                    "HTML / SEO",
                    "Важно",
                    "Нет мета-тега description",
                    "Поисковые системы не получат корректное описание страницы."
                ))
            if not parser.has_viewport:
                issues.append((
                    "Адаптивность / Код",
                    "Критично",
                    "Отсутствует meta viewport",
                    "Сайт не адаптирован под экраны мобильных устройств."
                ))
            if parser.h1_count == 0:
                issues.append((
                    "Структура HTML",
                    "Важно",
                    "Не найден заголовок <h1>",
                    "На странице отсутствует главный заголовок первого уровня."
                ))
            elif parser.h1_count > 1:
                issues.append((
                    "Структура HTML",
                    "Совет",
                    f"Найдено несколько тегов <h1> ({parser.h1_count} шт.)",
                    "Рекомендуется использовать только один <h1> на страницу."
                ))
            if parser.imgs_without_alt > 0:
                issues.append((
                    "Доступность / HTML",
                    "Важно",
                    f"Картинки без атрибута alt ({parser.imgs_without_alt} шт.)",
                    "Скринридеры и поисковики не смогут прочитать содержимое изображений."
                ))
            if parser.empty_links > 0:
                issues.append((
                    "Качество кода",
                    "Совет",
                    f"Пустые ссылки href='#' ({parser.empty_links} шт.)",
                    "В разметке найдены ссылки-заглушки без реального адреса."
                ))

            # Поиск потенциальных проблем в JS-коде внутри HTML
            if "eval(" in html_text:
                issues.append((
                    "JS / Безопасность",
                    "Критично",
                    "Использование функции eval()",
                    "В коде найдена небезопасная конструкция eval(), замедляющая работу и создающая уязвимости."
                ))
            if "console.log(" in html_text:
                issues.append((
                    "JS / Чистота кода",
                    "Совет",
                    "Оставлены отладочные console.log()",
                    "В продакшн-коде присутствуют вызовы вывода в консоль."
                ))

            if not issues:
                issues.append((
                    "Итог проверки",
                    "Совет",
                    "Грубых ошибок в HTML-коде не найдено",
                    "Базовая структура, заголовки и мета-теги в порядке."
                ))

    except urllib.error.HTTPError as e:
        issues.append((
            "Сеть / Сервер",
            "Критично",
            f"Сервер вернул ошибку HTTP {e.code}",
            f"Не удалось получить исходный код страницы: {e.reason}"
        ))
    except Exception as e:
        issues.append((
            "Ошибка подключения",
            "Критично",
            "Не удалось загрузить код сайта",
            str(e)
        ))

    return issues


def analyze_apk_package(file_path: str):
    issues = []
    try:
        if not zipfile.is_zipfile(file_path):
            return [(
                "Формат файла",
                "Критично",
                "Файл не является корректным APK-архивом",
                "Выберите валидный установочный файл .apk."
            )]

        with zipfile.ZipFile(file_path, "r") as apk:
            file_list = apk.namelist()

            # 1. Проверка структуры APK
            has_manifest = "AndroidManifest.xml" in file_list
            dex_files = [f for f in file_list if f.endswith(".dex")]
            so_files = [f for f in file_list if f.endswith(".so")]

            if not has_manifest:
                issues.append((
                    "Структура APK",
                    "Критично",
                    "Отсутствует AndroidManifest.xml",
                    "Пакет поврежден или не является полноценным Android-приложением."
                ))

            if not dex_files:
                issues.append((
                    "Байткод",
                    "Критично",
                    "Не найдены файлы classes.dex",
                    "Внутри архива отсутствует скомпилированный исполняемый код."
                ))
            elif len(dex_files) > 1:
                issues.append((
                    "Оптимизация / MultiDex",
                    "Совет",
                    f"Используется MultiDex ({len(dex_files)} dex-файлов)",
                    "Большой объем кода разбит на несколько DEX-архивов. Проверьте настройку R8/ProGuard."
                ))

            # 2. Проверка нативных библиотек (архитектуры)
            if so_files:
                has_64bit = any("arm64-v8a" in f or "x86_64" in f for f in so_files)
                if not has_64bit:
                    issues.append((
                        "Совместимость CPU",
                        "Критично",
                        "Нет 64-битных библиотек (arm64-v8a)",
                        "Приложение не пройдет проверку Google Play и не запустится на современных Android-устройствах."
                    ))

            # 3. Статический поиск строк в DEX и ресурсах (без сторонних бинарников)
            suspicious_urls = set()
            hardcoded_secrets = []
            secret_patterns = [
                (r"AIza[0-9A-Za-z\-_]{35}", "Возможный Google API Key в открытом виде"),
                (r"sk-[a-zA-Z0-9]{32,}", "Возможный секретный токен (sk-...) в коде"),
                (r"http://[a-zA-Z0-9\.\-]+", "Нешифрованные HTTP-ссылки внутри байткода"),
            ]

            for dex_name in dex_files[:3]:  # Проверяем первые 3 dex-файла для скорости
                dex_data = apk.read(dex_name)
                # Извлекаем читаемые ASCII-строки длиной от 6 символов
                strings = re.findall(b"[ -~]{6,}", dex_data)
                joined_text = b"
".join(strings).decode("ascii", errors="ignore")

                for pattern, desc in secret_patterns:
                    matches = re.findall(pattern, joined_text)
                    if matches:
                        if "http://" in pattern:
                            for m in matches[:5]:
                                if "schemas.android.com" not in m and "www.w3.org" not in m:
                                    suspicious_urls.add(m)
                        else:
                            hardcoded_secrets.append(desc)

            if hardcoded_secrets:
                for sec in set(hardcoded_secrets):
                    issues.append((
                        "Безопасность кода",
                        "Критично",
                        sec,
                        "В скомпилированном DEX-коде найдены строки, похожие на жестко вшитые ключи доступа."
                    ))

            if suspicious_urls:
                sample_urls = ", ".join(list(suspicious_urls)[:3])
                issues.append((
                    "Сетевая безопасность",
                    "Важно",
                    f"Найдены открытые HTTP-адреса ({len(suspicious_urls)} шт.)",
                    f"Примеры: {sample_urls}. Android 9+ блокирует открытый трафик по умолчанию."
                ))

            # 4. Проверка отсутствия обфускации (поиск типичных имен пакетов в DEX)
            if dex_files:
                first_dex = apk.read(dex_files[0]).decode("ascii", errors="ignore")
                if "MainActivity" in first_dex and "Retrofit" in first_dex:
                    issues.append((
                        "Защита кода (ProGuard/R8)",
                        "Совет",
                        "Код не обфусцирован",
                        "Имена классов (например, MainActivity) читаются в открытом виде. Включите minifyEnabled = true при сборке релиза."
                    ))

            if not issues:
                issues.append((
                    "Итог анализа APK",
                    "Совет",
                    "Критичных проблем в структуре пакета не выявлено",
                    f"Проверено файлов в архиве: {len(file_list)}, DEX-модулей: {len(dex_files)}."
                ))

    except Exception as e:
        issues.append((
            "Ошибка разбора APK",
            "Критично",
            "Сбой при распаковке и чтении пакета",
            str(e)
        ))

    return issues


def main(page: ft.Page):
    page.title = "3pf"
    page.theme_mode = ft.ThemeMode.LIGHT
    page.padding = 16
    page.scroll = ft.ScrollMode.AUTO

    title = ft.Text("3pf", size=32, weight=ft.FontWeight.BOLD)
    subtitle = ft.Text("Статический анализатор кода сайтов и APK", size=14, color=ft.Colors.GREY_600)

    url_input = ft.TextField(
        label="Введите URL сайта для проверки кода",
        value="https://",
        border_radius=12,
    )

    selected_apk_path = {"path": None}
    apk_label = ft.Text("APK-файл не выбран", size=13, color=ft.Colors.GREY_700)

    progress_ring = ft.ProgressRing(visible=False)
    status_text = ft.Text("", size=13, color=ft.Colors.BLUE_700)
    results_column = ft.Column(spacing=12)

    def create_issue_card(category: str, severity: str, issue_title: str, description: str):
        if severity == "Критично":
            badge_bg = ft.Colors.RED_100
            badge_text = ft.Colors.RED_900
        elif severity == "Важно":
            badge_bg = ft.Colors.ORANGE_100
            badge_text = ft.Colors.ORANGE_900
        else:
            badge_bg = ft.Colors.BLUE_100
            badge_text = ft.Colors.BLUE_900

        return ft.Container(
            bgcolor=ft.Colors.WHITE,
            border_radius=12,
            padding=16,
            border=ft.border.all(1, ft.Colors.GREY_300),
            content=ft.Column(
                spacing=6,
                controls=[
                    ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        controls=[
                            ft.Text(category, size=12, color=ft.Colors.GREY_600, weight=ft.FontWeight.W_500),
                            ft.Container(
                                bgcolor=badge_bg,
                                border_radius=6,
                                padding=ft.padding.symmetric(horizontal=8, vertical=4),
                                content=ft.Text(severity, size=12, color=badge_text, weight=ft.FontWeight.BOLD),
                            ),
                        ],
                    ),
                    ft.Text(issue_title, size=16, weight=ft.FontWeight.BOLD),
                    ft.Text(description, size=14, color=ft.Colors.GREY_800),
                ],
            ),
        )

    def on_apk_picked(e: ft.FilePickerResultEvent):
        if e.files and len(e.files) > 0:
            selected_apk_path["path"] = e.files[0].path
            apk_label.value = f"Выбран файл: {e.files[0].name}"
            analyze_apk_btn.disabled = False
        else:
            selected_apk_path["path"] = None
            apk_label.value = "APK-файл не выбран"
            analyze_apk_btn.disabled = True
        page.update()

    file_picker = ft.FilePicker(on_result=on_apk_picked)
    page.overlay.append(file_picker)

    def start_site_audit(e):
        raw_url = url_input.value.strip()
        if len(raw_url) <= 4:
            return

        analyze_site_btn.disabled = True
        analyze_apk_btn.disabled = True
        progress_ring.visible = True
        status_text.value = "Загружаем исходный код страницы и анализируем структуру..."
        results_column.controls.clear()
        page.update()

        def worker():
            found = analyze_website_code(raw_url)
            for cat, sev, t, desc in found:
                results_column.controls.append(create_issue_card(cat, sev, t, desc))

            progress_ring.visible = False
            status_text.value = ""
            analyze_site_btn.disabled = False
            if selected_apk_path["path"]:
                analyze_apk_btn.disabled = False
            page.update()

        threading.Thread(target=worker, daemon=True).start()

    def start_apk_audit(e):
        apk_path = selected_apk_path["path"]
        if not apk_path:
            return

        analyze_site_btn.disabled = True
        analyze_apk_btn.disabled = True
        progress_ring.visible = True
        status_text.value = "Распаковываем APK и сканируем DEX-байткод (это может занять время)..."
        results_column.controls.clear()
        page.update()

        def worker():
            found = analyze_apk_package(apk_path)
            for cat, sev, t, desc in found:
                results_column.controls.append(create_issue_card(cat, sev, t, desc))

            progress_ring.visible = False
            status_text.value = ""
            analyze_site_btn.disabled = False
            analyze_apk_btn.disabled = False
            page.update()

        threading.Thread(target=worker, daemon=True).start()

    analyze_site_btn = ft.ElevatedButton(
        text="Проверить код сайта",
        on_click=start_site_audit,
        width=float("inf"),
        height=48,
        style=ft.ButtonStyle(
            shape=ft.RoundedRectangleBorder(radius=12),
            bgcolor=ft.Colors.BLUE_600,
            color=ft.Colors.WHITE,
        ),
    )

    pick_apk_btn = ft.OutlinedButton(
        text="Выбрать .apk файл с телефона",
        on_click=lambda _: file_picker.pick_files(allowed_extensions=["apk"], allow_multiple=False),
        width=float("inf"),
        height=45,
    )

    analyze_apk_btn = ft.ElevatedButton(
        text="Разобрать APK-пакет",
        on_click=start_apk_audit,
        disabled=True,
        width=float("inf"),
        height=48,
        style=ft.ButtonStyle(
            shape=ft.RoundedRectangleBorder(radius=12),
            bgcolor=ft.Colors.DEEP_PURPLE_600,
            color=ft.Colors.WHITE,
        ),
    )

    page.add(
        title,
        subtitle,
        ft.Divider(height=16),
        ft.Text("1. Аудит исходного кода сайта", size=16, weight=ft.FontWeight.BOLD),
        url_input,
        analyze_site_btn,
        ft.Divider(height=20),
        ft.Text("2. Статический разбор APK", size=16, weight=ft.FontWeight.BOLD),
        pick_apk_btn,
        apk_label,
        analyze_apk_btn,
        ft.Divider(height=16),
        ft.Row([progress_ring], alignment=ft.MainAxisAlignment.CENTER),
        ft.Row([status_text], alignment=ft.MainAxisAlignment.CENTER),
        results_column,
    )


if __name__ == "__main__":
    ft.app(target=main)
