import flet as ft
import urllib.request
import urllib.error
import ssl
import re
import zipfile
import os
from html.parser import HTMLParser


class SimpleHTMLAnalyzer(HTMLParser):
    def __init__(self):
        super().__init__()
        self.has_title = False
        self.title_text = ""
        self.in_title = False
        self.has_description = False
        self.has_viewport = False
        self.h1_count = 0
        self.imgs_without_alt = 0
        self.dead_links = 0
        self.inline_scripts = []
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag == "title":
            self.has_title = True
            self.in_title = True
        elif tag == "meta":
            name = attrs_dict.get("name", "").lower()
            if name == "description" and attrs_dict.get("content", "").strip():
                self.has_description = True
            elif name == "viewport":
                self.has_viewport = True
        elif tag == "h1":
            self.h1_count += 1
        elif tag == "img":
            if "alt" not in attrs_dict or not attrs_dict.get("alt", "").strip():
                self.imgs_without_alt += 1
        elif tag == "a":
            href = attrs_dict.get("href", "").strip()
            if href in ("", "#", "javascript:void(0)", "javascript:;"):
                self.dead_links += 1
        elif tag == "script":
            if "src" not in attrs_dict:
                self.in_script = True

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_title:
            self.title_text += data
        elif self.in_script:
            self.inline_scripts.append(data)


def analyze_website_code(url: str):
    issues = []
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if url.startswith("http://"):
        issues.append((
            "Безопасность",
            "Критично",
            "Используется незащищенный HTTP",
            "Сайт работает без шифрования SSL/TLS. Переведите домен на HTTPS."
        ))

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (3pf-Code-Auditor/1.0)"}
    )

    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.getheaders()}
            raw_bytes = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            html_code = raw_bytes.decode(charset, errors="replace")

            if "content-security-policy" not in headers:
                issues.append((
                    "Безопасность / HTTP",
                    "Важно",
                    "Отсутствует заголовок Content-Security-Policy (CSP)",
                    "Сервер не ограничивает загрузку сторонних скриптов, повышается риск XSS-атак."
                ))
            if "x-frame-options" not in headers:
                issues.append((
                    "Безопасность / HTTP",
                    "Совет",
                    "Нет защиты от кликджекинга (X-Frame-Options)",
                    "Страницу можно встроить в чужой <iframe> на стороннем сайте."
                ))

            parser = SimpleHTMLAnalyzer()
            parser.feed(html_code)

            if not parser.has_title or not parser.title_text.strip():
                issues.append((
                    "HTML / SEO",
                    "Критично",
                    "Отсутствует или пустой тег <title>",
                    "Поисковики и браузер не понимают заголовок страницы."
                ))
            if not parser.has_description:
                issues.append((
                    "HTML / SEO",
                    "Важно",
                    "Не найден meta name='description'",
                    "В поисковой выдаче вместо нормального описания подтянется случайный кусок текста."
                ))
            if not parser.has_viewport:
                issues.append((
                    "Верстка / Mobile",
                    "Критично",
                    "Нет тега <meta name='viewport'>",
                    "На мобильных устройствах страница будет отображаться как уменьшенная десктопная версия."
                ))
            if parser.h1_count == 0:
                issues.append((
                    "HTML / Структура",
                    "Важно",
                    "На странице нет ни одного заголовка <h1>",
                    "Нарушена семантическая иерархия документа."
                ))
            elif parser.h1_count > 1:
                issues.append((
                    "HTML / Структура",
                    "Совет",
                    f"Найдено несколько заголовков <h1> ({parser.h1_count} шт.)",
                    "Рекомендуется использовать один главный заголовок <h1> на страницу."
                ))

            if parser.imgs_without_alt > 0:
                issues.append((
                    "Доступность / HTML",
                    "Совет",
                    f"Картинки без атрибута alt: {parser.imgs_without_alt} шт.",
                    "При сбое загрузки картинки пользователь увидит пустое место, а скринридеры не прочитают описание."
                ))

            if parser.dead_links > 0:
                issues.append((
                    "HTML / Ссылки",
                    "Важно",
                    f"Обнаружены ссылки-заглушки (href='#'): {parser.dead_links} шт.",
                    "Нерабочие ссылки портят навигацию и выглядят как недоделанная верстка."
                ))

            all_js = chr(10).join(parser.inline_scripts)
            if "eval(" in all_js:
                issues.append((
                    "JavaScript / Код",
                    "Критично",
                    "Обнаружен вызов eval() во встроенном JS",
                    "Функция eval() выполняет произвольный текст как код — это серьезная уязвимость и тормоза."
                ))
            if "console.log(" in all_js:
                issues.append((
                    "JavaScript / Код",
                    "Совет",
                    "В продакшн-коде остались вызовы console.log()",
                    "Уберите отладочные выводы в консоль перед публикацией сайта."
                ))

            if not issues:
                issues.append((
                    "Итог",
                    "OK",
                    "Грубых ошибок в исходном коде не найдено",
                    f"Проверено {len(html_code)} символов разметки и заголовки ответа сервера."
                ))

    except urllib.error.HTTPError as e:
        issues.append((
            "Сеть / Сервер",
            "Критично",
            f"Сервер вернул ошибку HTTP {e.code}",
            f"Причина: {e.reason}. Проверьте доступность страницы."
        ))
    except Exception as e:
        issues.append((
            "Ошибка запроса",
            "Критично",
            "Не удалось получить исходный код страницы",
            str(e)
        ))

    return issues


def analyze_apk_file(file_path: str):
    issues = []
    if not file_path or not os.path.exists(file_path):
        return [("Файл", "Критично", "Файл не найден", "Выберите корректный .apk файл на устройстве.")]

    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            names = zf.namelist()

            if "AndroidManifest.xml" not in names:
                issues.append((
                    "Структура APK",
                    "Критично",
                    "Отсутствует AndroidManifest.xml",
                    "Архив поврежден или не является валидным установочным пакетом Android."
                ))

            dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
            if not dex_files:
                issues.append((
                    "Байткод / DEX",
                    "Критично",
                    "Не найдены исполняемые файлы classes.dex",
                    "Внутри APK отсутствует скомпилированный код приложения."
                ))

            so_files = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
            if so_files:
                has_arm64 = any("arm64-v8a" in n for n in so_files)
                if not has_arm64:
                    issues.append((
                        "Совместимость / CPU",
                        "Критично",
                        "Нет нативных библиотек под 64-bit (arm64-v8a)",
                        "Современные смартфоны могут отказаться устанавливать приложение без 64-битной архитектуры."
                    ))

            obfuscated = False
            http_urls = set()
            secret_hits = []

            secret_patterns = [
                (r"AIza[0-9A-Za-z\-_]{35}", "Google / Firebase API Key"),
                (r"sk-[0-9a-zA-Z]{32,}", "OpenAI Secret Key"),
                (r"ghp_[0-9a-zA-Z]{36}", "GitHub Personal Token"),
                (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
            ]

            for dex_name in dex_files[:3]:
                dex_bytes = zf.read(dex_name)
                if b"ProGuard" in dex_bytes or b"R8" in dex_bytes:
                    obfuscated = True

                text_chunk = dex_bytes.decode("latin-1", errors="ignore")

                found_http = re.findall(r"http://[a-zA-Z0-9.\-_:/]+", text_chunk)
                for link in found_http:
                    if "android.com" not in link and "www.w3.org" not in link and "apache.org" not in link:
                        http_urls.add(link[:60])

                for pattern, label in secret_patterns:
                    if re.search(pattern, text_chunk):
                        secret_hits.append(label)

            if secret_hits:
                unique_secrets = ", ".join(sorted(set(secret_hits)))
                issues.append((
                    "Безопасность / Утечка",
                    "Критично",
                    "Найдены зашитые в код секретные ключи",
                    f"В байткоде DEX обнаружены открытые ключи: {unique_secrets}. Злоумышленники могут вытащить их при декомпиляции."
                ))

            if http_urls:
                sample_links = ", ".join(list(http_urls)[:3])
                issues.append((
                    "Сеть / DEX",
                    "Важно",
                    f"Найдены незашифрованные http:// ссылки в коде ({len(http_urls)} шт.)",
                    f"Примеры: {sample_links}. Android 9+ по умолчанию блокирует открытый HTTP-трафик."
                ))

            if not obfuscated:
                issues.append((
                    "Защита кода",
                    "Совет",
                    "Не обнаружены следы обфускации (R8 / ProGuard)",
                    "Исходный код классов и методов легко читается при обратной сборке через JADX."
                ))

            issues.append((
                "Сводка распаковки",
                "OK",
                f"Проверено файлов внутри APK: {len(names)}",
                f"Найдено DEX-модулей: {len(dex_files)}, нативных .so библиотек: {len(so_files)}."
            ))

    except zipfile.BadZipFile:
        issues.append((
            "Ошибка архива",
            "Критично",
            "Не удалось распаковать файл как APK",
            "Файл поврежден или имеет неверный формат."
        ))
    except Exception as e:
        issues.append((
            "Ошибка анализа",
            "Критично",
            "Сбой при разборе байткода APK",
            str(e)
        ))

    return issues


def main(page: ft.Page):
    page.title = "3pf"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 16
    page.scroll = ft.ScrollMode.AUTO

    selected_apk_path = {"path": None}

    header = ft.Row(
        controls=[
            ft.Icon(ft.Icons.BUG_REPORT_ROUNDED, color=ft.Colors.CYAN_400, size=30),
            ft.Text("3pf", size=26, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
            ft.Container(
                content=ft.Text("CODE & APK AUDITOR", size=10, weight=ft.FontWeight.BOLD, color=ft.Colors.BLACK),
                bgcolor=ft.Colors.CYAN_400,
                padding=ft.padding.symmetric(horizontal=8, vertical=3),
                border_radius=6,
            ),
        ],
        alignment=ft.MainAxisAlignment.START,
    )

    url_input = ft.TextField(
        label="URL сайта для разбора кода",
        hint_text="https://example.com",
        border_radius=10,
        prefix_icon=ft.Icons.CODE,
    )

    apk_label = ft.Text("Файл APK не выбран", size=13, color=ft.Colors.GREY_400)
    results_column = ft.Column(spacing=10)
    loader = ft.ProgressRing(visible=False)

    def render_results(items):
        results_column.controls.clear()
        for category, severity, title, desc in items:
            if severity == "Критично":
                badge_bg = ft.Colors.RED_900
                badge_fg = ft.Colors.RED_200
            elif severity == "Важно":
                badge_bg = ft.Colors.ORANGE_900
                badge_fg = ft.Colors.ORANGE_200
            elif severity == "OK":
                badge_bg = ft.Colors.GREEN_900
                badge_fg = ft.Colors.GREEN_200
            else:
                badge_bg = ft.Colors.BLUE_900
                badge_fg = ft.Colors.BLUE_200

            card = ft.Container(
                bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
                border_radius=12,
                padding=14,
                content=ft.Column(
                    spacing=6,
                    controls=[
                        ft.Row(
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                            controls=[
                                ft.Text(category, size=12, color=ft.Colors.GREY_400, weight=ft.FontWeight.W_500),
                                ft.Container(
                                    content=ft.Text(severity, size=11, color=badge_fg, weight=ft.FontWeight.BOLD),
                                    bgcolor=badge_bg,
                                    padding=ft.padding.symmetric(horizontal=8, vertical=3),
                                    border_radius=6,
                                ),
                            ],
                        ),
                        ft.Text(title, size=15, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                        ft.Text(desc, size=13, color=ft.Colors.GREY_300),
                    ],
                ),
            )
            results_column.controls.append(card)
        page.update()

    def on_analyze_url(e):
        target = url_input.value.strip()
        if not target:
            return
        loader.visible = True
        results_column.controls.clear()
        page.update()

        issues = analyze_website_code(target)
        loader.visible = False
        render_results(issues)

    def on_file_picked(e: ft.FilePickerResultEvent):
        if e.files and len(e.files) > 0:
            selected_apk_path["path"] = e.files[0].path
            apk_label.value = f"Выбран: {e.files[0].name}"
            apk_label.color = ft.Colors.CYAN_300
        else:
            selected_apk_path["path"] = None
            apk_label.value = "Файл APK не выбран"
            apk_label.color = ft.Colors.GREY_400
        page.update()

    file_picker = ft.FilePicker(on_result=on_file_picked)
    page.overlay.append(file_picker)

    def on_analyze_apk(e):
        if not selected_apk_path["path"]:
            render_results([("APK", "Важно", "Сначала выберите .apk файл", "Нажмите кнопку выбора файла выше.")])
            return
        loader.visible = True
        results_column.controls.clear()
        page.update()

        issues = analyze_apk_file(selected_apk_path["path"])
        loader.visible = False
        render_results(issues)

    tabs = ft.Tabs(
        selected_index=0,
        animation_duration=200,
        tabs=[
            ft.Tab(
                text="Сайт (Код)",
                icon=ft.Icons.LANGUAGE,
                content=ft.Container(
                    padding=ft.padding.only(top=14),
                    content=ft.Column(
                        spacing=12,
                        controls=[
                            url_input,
                            ft.ElevatedButton(
                                "Разобрать код сайта",
                                icon=ft.Icons.SEARCH,
                                on_click=on_analyze_url,
                                style=ft.ButtonStyle(
                                    shape=ft.RoundedRectangleBorder(radius=10),
                                    padding=14,
                                ),
                            ),
                        ],
                    ),
                ),
            ),
            ft.Tab(
                text="Приложение (APK)",
                icon=ft.Icons.ANDROID,
                content=ft.Container(
                    padding=ft.padding.only(top=14),
                    content=ft.Column(
                        spacing=12,
                        controls=[
                            ft.OutlinedButton(
                                "Выбрать .apk файл на телефоне",
                                icon=ft.Icons.UPLOAD_FILE,
                                on_click=lambda _: file_picker.pick_files(allowed_extensions=["apk"]),
                            ),
                            apk_label,
                            ft.ElevatedButton(
                                "Декомпилировать и проверить APK",
                                icon=ft.Icons.SECURITY,
                                on_click=on_analyze_apk,
                                style=ft.ButtonStyle(
                                    shape=ft.RoundedRectangleBorder(radius=10),
                                    padding=14,
                                ),
                            ),
                        ],
                    ),
                ),
            ),
        ],
    )

    page.add(
        header,
        ft.Divider(height=16, color=ft.Colors.GREY_800),
        tabs,
        ft.Container(height=10),
        ft.Row([loader], alignment=ft.MainAxisAlignment.CENTER),
        results_column,
    )


ft.app(target=main)
