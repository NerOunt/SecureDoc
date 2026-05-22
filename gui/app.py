from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from tkinter import BOTH, END, LEFT, VERTICAL, filedialog, messagebox
import tkinter as tk
from tkinter import ttk

from crypto.rsa_keys import DEFAULT_RSA_KEY_SIZE, generate_and_save_key_pair
from utils.container import (
    APP_VERSION,
    ContainerError,
    create_secure_container,
    create_tampered_container,
    decrypt_container,
    read_manifest,
    validate_container_structure,
    verify_container_signature,
)


class SecureDocsApp:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.root.title("SecureDoc - защита электронных документов")
        self.root.geometry("1100x740")
        self.root.minsize(980, 660)

        self.source_file_var = tk.StringVar()
        self.recipient_public_key_var = tk.StringVar()
        self.sender_private_key_var = tk.StringVar()

        self.container_file_var = tk.StringVar()
        self.recipient_private_key_var = tk.StringVar()
        self.sender_public_key_var = tk.StringVar()

        self.status_var = tk.StringVar(value="Готово")
        self.last_verification_report: dict[str, object] | None = None

        self._configure_style()
        self._build_ui()

    def run(self) -> None:
        self.root.mainloop()

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        self.root.configure(bg="#f4f6f8")
        style.configure("TFrame", background="#f4f6f8")
        style.configure("TLabel", background="#f4f6f8", font=("Segoe UI", 10))
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"))
        style.configure("TButton", font=("Segoe UI", 10), padding=(10, 6))
        style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(12, 7))
        style.configure("TLabelframe", background="#f4f6f8", padding=12)
        style.configure("TLabelframe.Label", background="#f4f6f8", font=("Segoe UI", 10, "bold"))
        style.configure("TNotebook", background="#f4f6f8", borderwidth=0)
        style.layout(
            "TNotebook.Tab",
            [
                (
                    "Notebook.tab",
                    {
                        "sticky": "nswe",
                        "children": [
                            (
                                "Notebook.padding",
                                {
                                    "side": "top",
                                    "sticky": "nswe",
                                    "children": [
                                        (
                                            "Notebook.label",
                                            {"side": "top", "sticky": ""},
                                        )
                                    ],
                                },
                            )
                        ],
                    },
                )
            ],
        )
        style.configure(
            "TNotebook.Tab",
            background="#e6eaef",
            foreground="#26323f",
            padding=(14, 7),
            font=("Segoe UI", 10),
        )
        style.map(
            "TNotebook.Tab",
            background=[
                ("selected", "#f4f6f8"),
                ("active", "#edf1f5"),
                ("!selected", "#e6eaef"),
            ],
            foreground=[
                ("selected", "#111827"),
                ("active", "#1f2933"),
                ("!selected", "#26323f"),
            ],
            padding=[
                ("selected", (20, 11)),
                ("active", (15, 8)),
                ("!selected", (14, 7)),
            ],
            relief=[
                ("selected", "raised"),
                ("active", "raised"),
                ("!selected", "raised"),
            ],
        )

    def _build_ui(self) -> None:
        main = ttk.Frame(self.root, padding=16)
        main.pack(fill=BOTH, expand=True)

        header_bar = ttk.Frame(main)
        header_bar.pack(fill="x", pady=(0, 12))
        header_bar.columnconfigure(0, weight=1)

        header = ttk.Label(
            header_bar,
            text="Система защиты электронных документов",
            style="Header.TLabel",
        )
        header.grid(row=0, column=0, sticky="w")
        ttk.Button(
            header_bar,
            text="Подготовить демо",
            command=self._prepare_demo_package,
        ).grid(row=0, column=1, sticky="e", padx=(0, 10))
        ttk.Button(
            header_bar,
            text="О программе",
            command=self._show_about,
        ).grid(row=0, column=2, sticky="e")

        self.notebook = ttk.Notebook(main)
        self.notebook.pack(fill=BOTH, expand=True)

        self.create_tab = ttk.Frame(self.notebook, padding=14)
        self.open_tab = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(self.create_tab, text="Создание защищённого контейнера")
        self.notebook.add(self.open_tab, text="Открытие защищённого контейнера")

        self._build_create_tab(self.create_tab)
        self._build_open_tab(self.open_tab)

        status = ttk.Label(main, textvariable=self.status_var, anchor="w")
        status.pack(fill="x", pady=(10, 0))

    def _build_create_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)

        form = ttk.LabelFrame(parent, text="Параметры создания контейнера")
        form.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        form.columnconfigure(1, weight=1)

        self._add_file_row(
            form,
            row=0,
            label="Исходный документ",
            variable=self.source_file_var,
            command=self._choose_source_file,
        )
        self._add_file_row(
            form,
            row=1,
            label="Открытый ключ получателя",
            variable=self.recipient_public_key_var,
            command=lambda: self._choose_pem_file(self.recipient_public_key_var),
        )
        self._add_file_row(
            form,
            row=2,
            label="Закрытый ключ отправителя (для подписи)",
            variable=self.sender_private_key_var,
            command=lambda: self._choose_pem_file(self.sender_private_key_var),
        )

        buttons = ttk.Frame(parent)
        buttons.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        ttk.Button(
            buttons,
            text="Сгенерировать ключи",
            command=self._generate_keys,
        ).pack(side=LEFT)
        ttk.Button(
            buttons,
            text="Создать контейнер",
            style="Primary.TButton",
            command=self._create_container,
        ).pack(side=LEFT, padx=(10, 0))

        logs_frame = ttk.LabelFrame(parent, text="Результат и журнал операций")
        logs_frame.grid(row=2, column=0, sticky="nsew")
        logs_frame.rowconfigure(1, weight=1)
        logs_frame.columnconfigure(0, weight=1)

        self.create_log = self._make_text(logs_frame, height=12, row=1)
        self._add_log_buttons(logs_frame, self.create_log)
        self._log_create("Выберите файл, ключ получателя и ключ отправителя для подписи.")

    def _build_open_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=2)
        parent.rowconfigure(3, weight=1)

        form = ttk.LabelFrame(parent, text="Параметры открытия контейнера")
        form.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        form.columnconfigure(1, weight=1)

        self._add_file_row(
            form,
            row=0,
            label="Файл контейнера .sdoc",
            variable=self.container_file_var,
            command=self._choose_container_file,
        )
        self._add_file_row(
            form,
            row=1,
            label="Закрытый ключ получателя (для расшифровки)",
            variable=self.recipient_private_key_var,
            command=lambda: self._choose_pem_file(self.recipient_private_key_var),
        )
        self._add_file_row(
            form,
            row=2,
            label="Открытый ключ отправителя (для проверки подписи)",
            variable=self.sender_public_key_var,
            command=lambda: self._choose_pem_file(self.sender_public_key_var),
        )

        buttons = ttk.Frame(parent)
        buttons.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        ttk.Button(
            buttons,
            text="Проверить подпись",
            command=self._verify_signature,
        ).pack(side=LEFT)
        ttk.Button(
            buttons,
            text="Расшифровать контейнер",
            style="Primary.TButton",
            command=self._decrypt_container,
        ).pack(side=LEFT, padx=(10, 0))
        ttk.Button(
            buttons,
            text="Показать сведения о контейнере",
            command=self._show_manifest,
        ).pack(side=LEFT, padx=(10, 0))

        extra_buttons = ttk.Frame(parent)
        extra_buttons.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        ttk.Button(
            extra_buttons,
            text="Проверка безопасности контейнера",
            command=self._audit_container,
        ).pack(side=LEFT)
        ttk.Button(
            extra_buttons,
            text="Сохранить отчёт проверки безопасности",
            command=self._save_verification_report,
        ).pack(side=LEFT, padx=(10, 0))
        ttk.Button(
            extra_buttons,
            text="Создать тест подмены контейнера",
            command=self._create_tampered_container,
        ).pack(side=LEFT, padx=(10, 0))
        logs_frame = ttk.LabelFrame(parent, text="Результат и журнал операций")
        logs_frame.grid(row=3, column=0, sticky="nsew", padx=(0, 8))
        logs_frame.rowconfigure(1, weight=1)
        logs_frame.columnconfigure(0, weight=1)
        self.open_log = self._make_text(logs_frame, height=12, row=1)
        self._add_log_buttons(logs_frame, self.open_log)

        manifest_frame = ttk.LabelFrame(parent, text="Паспорт и сведения контейнера")
        manifest_frame.grid(row=3, column=1, sticky="nsew", padx=(8, 0))
        manifest_frame.rowconfigure(1, weight=1)
        manifest_frame.columnconfigure(0, weight=1)
        self._build_passport_panel(manifest_frame)
        self.manifest_text = self._make_text(manifest_frame, height=14, row=1)
        self._set_passport_view(
            verdict="Не проверено",
            status="neutral",
            structure="ожидает проверки",
            signature="ожидает проверки",
            integrity="ожидает проверки",
            fingerprint="не вычислен",
            algorithm="не определён",
            filename="контейнер не выбран",
        )

        self._log_open("Выберите .sdoc-контейнер и ключи для проверки и расшифровки.")

    def _build_passport_panel(self, parent: ttk.Frame) -> None:
        panel = tk.Frame(
            parent,
            bg="#ffffff",
            highlightbackground="#cbd5e1",
            highlightthickness=1,
            padx=8,
            pady=7,
        )
        panel.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        panel.columnconfigure(0, weight=1)

        title_row = tk.Frame(panel, bg="#ffffff")
        title_row.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        title_row.columnconfigure(0, weight=1)

        tk.Label(
            title_row,
            text="Паспорт безопасности",
            bg="#ffffff",
            fg="#111827",
            font=("Segoe UI", 10, "bold"),
        ).grid(row=0, column=0, sticky="w")
        self.passport_verdict_label = tk.Label(
            title_row,
            text="Не проверено",
            bg="#e5e7eb",
            fg="#374151",
            font=("Segoe UI", 9, "bold"),
            padx=8,
            pady=3,
            relief="solid",
            borderwidth=1,
        )
        self.passport_verdict_label.grid(row=0, column=1, sticky="e")

        fields = tk.Frame(panel, bg="#ffffff")
        fields.grid(row=1, column=0, sticky="ew")
        fields.columnconfigure(0, weight=1)
        fields.columnconfigure(1, weight=1)

        self.passport_values: dict[str, tk.Label] = {}
        self._add_passport_field(fields, "structure", "Структура", 0, 0)
        self._add_passport_field(fields, "signature", "Подпись", 0, 1)
        self._add_passport_field(fields, "integrity", "Целостность", 1, 0)
        self._add_passport_field(fields, "fingerprint", "Отпечаток", 1, 1)

    def _add_passport_field(self, parent: tk.Frame, key: str, title: str, row: int, column: int) -> None:
        cell = tk.Frame(parent, bg="#ffffff", padx=3, pady=2)
        cell.grid(row=row, column=column, sticky="ew")
        cell.columnconfigure(0, weight=1)

        tk.Label(
            cell,
            text=title,
            bg="#ffffff",
            fg="#64748b",
            font=("Segoe UI", 8),
        ).grid(row=0, column=0, sticky="w")
        value = tk.Label(
            cell,
            text="не определено",
            bg="#ffffff",
            fg="#111827",
            font=("Segoe UI", 9),
            anchor="w",
            justify="left",
            wraplength=260,
        )
        value.grid(row=1, column=0, sticky="ew")
        self.passport_values[key] = value

    def _set_passport_view(
        self,
        verdict: str,
        status: str,
        structure: str,
        signature: str,
        integrity: str,
        fingerprint: str,
        algorithm: str,
        filename: str,
    ) -> None:
        colors = {
            "success": ("#dcfce7", "#166534", "#86efac"),
            "error": ("#fee2e2", "#991b1b", "#fecaca"),
            "warning": ("#fef3c7", "#92400e", "#fde68a"),
            "neutral": ("#e5e7eb", "#374151", "#d1d5db"),
        }
        bg, fg, border = colors.get(status, colors["neutral"])
        self.passport_verdict_label.configure(text=verdict, bg=bg, fg=fg, highlightbackground=border)

        values = {
            "structure": structure,
            "signature": signature,
            "integrity": integrity,
            "fingerprint": fingerprint,
            "algorithm": algorithm,
            "filename": filename,
        }
        for key, value in values.items():
            if key in self.passport_values:
                self.passport_values[key].configure(text=value)

    def _add_file_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: tk.StringVar,
        command,
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=6)
        entry = ttk.Entry(parent, textvariable=variable)
        entry.grid(row=row, column=1, sticky="ew", pady=6)
        ttk.Button(parent, text="Обзор", command=command).grid(row=row, column=2, sticky="e", padx=(10, 0), pady=6)

    def _add_log_buttons(self, parent: ttk.Frame, log_widget: tk.Text) -> None:
        toolbar = ttk.Frame(parent)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        ttk.Button(
            toolbar,
            text="Очистить журнал",
            command=lambda: self._clear_log(log_widget),
        ).pack(side=LEFT)
        ttk.Button(
            toolbar,
            text="Сохранить журнал",
            command=lambda: self._save_log(log_widget),
        ).pack(side=LEFT, padx=(10, 0))

    def _make_text(self, parent: ttk.Frame, height: int, row: int = 0) -> tk.Text:
        wrapper = ttk.Frame(parent)
        wrapper.grid(row=row, column=0, sticky="nsew")
        wrapper.rowconfigure(0, weight=1)
        wrapper.columnconfigure(0, weight=1)

        text = tk.Text(
            wrapper,
            height=height,
            wrap="word",
            font=("Consolas", 10),
            bg="#ffffff",
            fg="#1f2933",
            relief="solid",
            borderwidth=1,
        )
        scrollbar = ttk.Scrollbar(wrapper, orient=VERTICAL, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        text.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        text.configure(state="disabled")
        return text

    def _prepare_demo_package(self) -> None:
        demo_root = filedialog.askdirectory(title="Выберите папку для демонстрационного набора")
        if not demo_root:
            return

        demo_dir = Path(demo_root) / f"SecureDoc_demo_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        document_path = demo_dir / "demo_document.txt"
        private_key_path = demo_dir / "demo_private_key.pem"
        public_key_path = demo_dir / "demo_public_key.pem"
        container_path = demo_dir / "demo_document.sdoc"

        try:
            self._set_busy("Подготовка демонстрационного набора...")
            demo_dir.mkdir(parents=True, exist_ok=False)

            document_text = "\n".join(
                [
                    "Демонстрационный документ SecureDoc",
                    f"Сформирован: {self._now_text()}",
                    "",
                    "Этот файл будет помещён в защищённый контейнер .sdoc.",
                    "Внутри демонстрируются:",
                    "- шифрование данных AES-256-GCM;",
                    "- защита AES-ключа через RSA-OAEP;",
                    "- цифровая подпись RSA-PSS;",
                    "- проверка безопасности структуры, подписи и целостности контейнера.",
                    "",
                ]
            )
            document_path.write_text(document_text, encoding="utf-8")

            saved_private, saved_public = generate_and_save_key_pair(
                private_key_path=private_key_path,
                public_key_path=public_key_path,
                key_size=DEFAULT_RSA_KEY_SIZE,
            )
            created_container = create_secure_container(
                source_file=document_path,
                recipient_public_key_file=saved_public,
                sender_private_key_file=saved_private,
                output_file=container_path,
            )
            tampered_container = create_tampered_container(created_container)

            self.source_file_var.set(str(document_path))
            self.recipient_public_key_var.set(str(saved_public))
            self.sender_private_key_var.set(str(saved_private))
            self.container_file_var.set(str(created_container))
            self.recipient_private_key_var.set(str(saved_private))
            self.sender_public_key_var.set(str(saved_public))
            self.last_verification_report = None

            message = (
                "Демонстрационный набор подготовлен.\n"
                f"Папка: {demo_dir}\n"
                f"Документ: {document_path}\n"
                f"Контейнер: {created_container}\n"
                f"Контейнер с подменой: {tampered_container}\n"
                f"Закрытый ключ: {saved_private}\n"
                f"Открытый ключ: {saved_public}"
            )
            self._log_create(message, level="success")
            self._log_open(message, level="success")
            self._clear_manifest_text(selected_container=str(created_container))
            self._set_passport_view(
                verdict="Контейнер выбран",
                status="neutral",
                structure="ожидает проверки",
                signature="ожидает проверки",
                integrity="ожидает проверки",
                fingerprint="не вычислен",
                algorithm="не определён",
                filename=Path(created_container).name,
            )
            self.notebook.select(self.open_tab)

            messagebox.showinfo(
                "Демонстрационный набор",
                "Демо готово. Поля заполнены автоматически.\n\n"
                "В папке также создан контейнер с подменой *_tampered.sdoc.\n\n"
                "На вкладке открытия можно показать сведения, проверить подпись, "
                "провести проверку безопасности и расшифровать контейнер.",
            )
        except Exception as exc:
            self._show_error("Не удалось подготовить демонстрационный набор", exc, log_area="both")
        finally:
            self._set_ready()

    def _choose_source_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите электронный документ",
            filetypes=[
                ("Документы", "*.pdf *.docx *.doc *.txt *.rtf *.xlsx *.png *.jpg *.jpeg"),
                ("Все файлы", "*.*"),
            ],
        )
        if path:
            self.source_file_var.set(path)

    def _choose_container_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите контейнер .sdoc",
            filetypes=[("SecureDoc container", "*.sdoc"), ("Все файлы", "*.*")],
        )
        if path:
            self.container_file_var.set(path)
            self.last_verification_report = None
            self._clear_manifest_text(selected_container=path)
            self._set_passport_view(
                verdict="Контейнер выбран",
                status="neutral",
                structure="ожидает проверки",
                signature="ожидает проверки",
                integrity="ожидает проверки",
                fingerprint="не вычислен",
                algorithm="не определён",
                filename=Path(path).name,
            )
            self._log_open("Контейнер выбран. Для просмотра метаданных нажмите «Показать сведения о контейнере».")

    def _choose_pem_file(self, variable: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            title="Выберите PEM-ключ",
            filetypes=[("PEM keys", "*.pem *.key *.pub"), ("Все файлы", "*.*")],
        )
        if path:
            variable.set(path)

    def _generate_keys(self) -> None:
        private_path = filedialog.asksaveasfilename(
            title="Сохранить закрытый ключ",
            defaultextension=".pem",
            initialfile="private_key.pem",
            filetypes=[("PEM", "*.pem"), ("Все файлы", "*.*")],
        )
        if not private_path:
            return

        private = Path(private_path)
        public_path = private.with_name("public_key.pem")
        if public_path.exists():
            public_path = private.with_name(f"{private.stem}_public.pem")

        try:
            self._set_busy("Генерация RSA-ключей...")
            self._log_create("Начата генерация RSA-ключей.", level="info")
            saved_private, saved_public = generate_and_save_key_pair(
                private_key_path=private,
                public_key_path=public_path,
                key_size=DEFAULT_RSA_KEY_SIZE,
            )
            self.sender_private_key_var.set(str(saved_private))
            self.recipient_public_key_var.set(str(saved_public))

            message = (
                f"RSA-ключи {DEFAULT_RSA_KEY_SIZE} бит созданы.\n"
                f"Закрытый ключ: {saved_private}\n"
                f"Открытый ключ: {saved_public}"
            )
            self._log_create(message, level="success")
            messagebox.showinfo("Генерация ключей", "Ключи успешно сохранены в PEM-файлы.")
        except Exception as exc:
            self._show_error("Не удалось сгенерировать ключи", exc, log_area="both")
        finally:
            self._set_ready()

    def _create_container(self) -> None:
        source = self.source_file_var.get().strip()
        public_key = self.recipient_public_key_var.get().strip()
        private_key = self.sender_private_key_var.get().strip()

        if not source:
            self._show_warning("Недостаточно данных", "Не выбран исходный документ.", log_area="create")
            return
        if not public_key:
            self._show_warning("Недостаточно данных", "Не выбран открытый ключ получателя.", log_area="create")
            return
        if not private_key:
            self._show_warning("Недостаточно данных", "Не выбран закрытый ключ отправителя для подписи.", log_area="create")
            return

        initial_name = f"{Path(source).name}.sdoc"
        output = filedialog.asksaveasfilename(
            title="Сохранить защищённый контейнер",
            defaultextension=".sdoc",
            initialfile=initial_name,
            filetypes=[("SecureDoc container", "*.sdoc"), ("Все файлы", "*.*")],
        )
        if not output:
            return

        try:
            self._set_busy("Создание защищённого контейнера...")
            self._log_create("Начато создание защищённого контейнера.", level="info")
            container_path = create_secure_container(source, public_key, private_key, output)
            self._log_create(f"Контейнер создан: {container_path}", level="success")
            self._log_create("Исходный файл не изменялся и не удалялся.", level="success")
            messagebox.showinfo("Готово", f"Защищённый контейнер создан:\n{container_path}")
        except Exception as exc:
            self._show_error("Не удалось создать контейнер", exc, log_area="create")
        finally:
            self._set_ready()

    def _verify_signature(self) -> None:
        container = self.container_file_var.get().strip()
        public_key = self.sender_public_key_var.get().strip()

        if not container:
            self._show_warning("Недостаточно данных", "Не выбран файл контейнера.", log_area="open")
            return
        if not public_key:
            self._show_warning("Недостаточно данных", "Не выбран открытый ключ отправителя.", log_area="open")
            return

        try:
            self._set_busy("Проверка цифровой подписи...")
            self._log_open("Начата проверка структуры контейнера и цифровой подписи.", level="info")
            manifest = read_manifest(container)
            is_valid = verify_container_signature(container, public_key)

            if is_valid:
                result = "Подпись действительна."
                integrity = "Целостность контейнера подтверждена цифровой подписью."
                conclusion = "Контейнер подходит для дальнейшей расшифровки."
                self._log_open(result, level="success")
                messagebox.showinfo("Проверка подписи", "Подпись корректна.")
            else:
                result = "Подпись недействительна: контейнер был изменён или ключ не соответствует."
                integrity = "Целостность контейнера не подтверждена."
                conclusion = "Контейнер нельзя считать подлинным; расшифровку выполнять не рекомендуется."
                self._log_open(result, level="error")
                messagebox.showerror("Проверка подписи", result)

            self.last_verification_report = self._make_report_data(
                container=container,
                manifest=manifest,
                signature_result=result,
                integrity_status=integrity,
                conclusion=conclusion,
            )
            container_hash = self._sha256_file(container)
            self._set_passport_view(
                verdict="Подпись корректна" if is_valid else "Подпись не прошла",
                status="success" if is_valid else "error",
                structure="корректна",
                signature="действительна" if is_valid else "недействительна",
                integrity="подтверждена" if is_valid else "нарушена",
                fingerprint=self._short_fingerprint(container_hash),
                algorithm=str(manifest.get("signature_algorithm", "не указано")),
                filename=Path(container).name,
            )
        except Exception as exc:
            message = self._friendly_error_message(exc)
            self.last_verification_report = self._make_report_data(
                container=container,
                manifest={},
                signature_result=f"Проверка подписи не выполнена: {message}",
                integrity_status="Не определён.",
                conclusion="Проверить контейнер не удалось.",
            )
            self._set_passport_view(
                verdict="Проверка не выполнена",
                status="error",
                structure="не подтверждена",
                signature="не проверялась",
                integrity="не определена",
                fingerprint="не вычислен",
                algorithm="не определён",
                filename=Path(container).name if container else "контейнер не выбран",
            )
            self._show_error("Не удалось проверить подпись", exc, log_area="open")
        finally:
            self._set_ready()

    def _audit_container(self) -> None:
        container = self.container_file_var.get().strip()
        public_key = self.sender_public_key_var.get().strip()

        if not container:
            self._show_warning("Недостаточно данных", "Не выбран файл контейнера.", log_area="open")
            return
        if not public_key:
            self._show_warning("Недостаточно данных", "Не выбран открытый ключ отправителя.", log_area="open")
            return

        try:
            self._set_busy("Проверка безопасности защищённого контейнера...")
            self._log_open("Начата проверка безопасности защищённого контейнера.", level="info")

            validate_container_structure(container)
            manifest = read_manifest(container)
            container_hash = self._sha256_file(container)
            fingerprint = self._short_fingerprint(container_hash)
            is_valid = verify_container_signature(container, public_key)

            if is_valid:
                signature_result = "Подпись действительна."
                integrity_status = "Целостность подтверждена."
                verdict = "Контейнер безопасен"
                conclusion = "Контейнер подлинный, не изменён и может быть безопасно расшифрован."
                self._log_open("Проверка безопасности пройдена: контейнер подлинный и не изменён.", level="success")
            else:
                signature_result = "Подпись недействительна: контейнер был изменён или ключ не соответствует."
                integrity_status = "Целостность нарушена."
                verdict = "Контейнер скомпрометирован"
                conclusion = "Контейнер был изменён или выбран неверный ключ отправителя."
                self._log_open("Проверка безопасности не пройдена: подпись контейнера недействительна.", level="error")

            self.last_verification_report = self._make_report_data(
                container=container,
                manifest=manifest,
                signature_result=signature_result,
                integrity_status=integrity_status,
                conclusion=conclusion,
                container_hash=container_hash,
                fingerprint=fingerprint,
                verdict=verdict,
            )
            self._show_audit_passport(
                manifest=manifest,
                structure_status="корректна",
                signature_status="действительна" if is_valid else "недействительна",
                integrity_status="подтверждена" if is_valid else "нарушена",
                container_hash=container_hash,
                fingerprint=fingerprint,
                verdict=verdict,
                conclusion=conclusion,
            )

            if is_valid:
                messagebox.showinfo("Проверка безопасности контейнера", "Контейнер безопасен: подпись действительна, целостность подтверждена.")
            else:
                messagebox.showerror("Проверка безопасности контейнера", "Контейнер скомпрометирован: подпись недействительна.")
        except Exception as exc:
            message = self._friendly_error_message(exc)
            self.last_verification_report = self._make_report_data(
                container=container,
                manifest={},
                signature_result=f"Проверка безопасности не выполнена: {message}",
                integrity_status="Не подтверждена.",
                conclusion="Контейнер повреждён или структура неверна.",
                verdict="Контейнер скомпрометирован",
            )
            self._show_audit_passport(
                manifest={},
                structure_status="некорректна",
                signature_status="не проверялась",
                integrity_status="не подтверждена",
                container_hash="",
                fingerprint="",
                verdict="Контейнер скомпрометирован",
                conclusion=message,
            )
            self._show_error("Не удалось провести проверку безопасности контейнера", exc, log_area="open")
        finally:
            self._set_ready()

    def _decrypt_container(self) -> None:
        container = self.container_file_var.get().strip()
        private_key = self.recipient_private_key_var.get().strip()
        public_key = self.sender_public_key_var.get().strip()

        if not container:
            self._show_warning("Недостаточно данных", "Не выбран файл контейнера.", log_area="open")
            return
        if not private_key:
            self._show_warning("Недостаточно данных", "Не выбран закрытый ключ получателя.", log_area="open")
            return
        if not public_key:
            self._show_warning("Недостаточно данных", "Не выбран открытый ключ отправителя.", log_area="open")
            return

        output_dir = filedialog.askdirectory(title="Выберите папку для восстановленного файла")
        if not output_dir:
            return

        try:
            self._set_busy("Проверка подписи и расшифровка контейнера...")
            self._log_open("Начата проверка подписи и расшифровка контейнера.", level="info")
            restored_path = decrypt_container(container, private_key, public_key, output_dir)
            self._log_open(f"Документ восстановлен: {restored_path}", level="success")
            messagebox.showinfo("Готово", f"Документ восстановлен:\n{restored_path}")
        except Exception as exc:
            self._show_error("Не удалось расшифровать контейнер", exc, log_area="open")
        finally:
            self._set_ready()

    def _show_manifest(self, show_warning: bool = True) -> None:
        container = self.container_file_var.get().strip()
        if not container:
            if show_warning:
                self._show_warning("Недостаточно данных", "Не выбран файл контейнера.", log_area="open")
            return

        try:
            manifest = read_manifest(container)
            container_hash = self._sha256_file(container)
            lines = [
                "Сведения о контейнере загружены",
                "",
                f"Файл контейнера: {Path(container).name}",
                f"Путь: {container}",
                "",
                f"Имя исходного файла: {manifest.get('original_filename', '')}",
                f"Размер исходного файла: {self._format_size(manifest.get('original_size'))}",
                f"SHA-256 исходного файла: {manifest.get('sha256_original', '')}",
                f"Создан: {manifest.get('created_at', '')}",
                "",
                f"Шифрование: {manifest.get('encryption_algorithm', '')}",
                f"Защита ключа: {manifest.get('key_encryption_algorithm', '')}",
                f"Подпись: {manifest.get('signature_algorithm', '')}",
                f"Версия приложения: {manifest.get('app_version', '')}",
                "",
                f"SHA-256 контейнера: {container_hash}",
                f"Короткий отпечаток: {self._short_fingerprint(container_hash)}",
            ]
            self.manifest_text.configure(state="normal")
            self.manifest_text.delete("1.0", END)
            self.manifest_text.insert(END, "\n".join(lines))
            self.manifest_text.configure(state="disabled")
            if not self._current_report_for_container(container):
                self._set_passport_view(
                    verdict="Сведения загружены",
                    status="neutral",
                    structure="структура читается",
                    signature="ещё не проверялась",
                    integrity="ещё не проверялась",
                    fingerprint=self._short_fingerprint(container_hash),
                    algorithm=str(manifest.get("encryption_algorithm", "не указано")),
                    filename=Path(container).name,
                )
            self._log_open("Метаданные контейнера загружены.", level="success")
        except Exception as exc:
            self._show_error("Не удалось прочитать сведения о контейнере", exc, log_area="open")

    def _clear_manifest_text(self, selected_container: str = "") -> None:
        if selected_container:
            text = "Нажмите «Показать сведения о контейнере», чтобы загрузить сведения."
        else:
            text = ""
        self.manifest_text.configure(state="normal")
        self.manifest_text.delete("1.0", END)
        if text:
            self.manifest_text.insert(END, text)
        self.manifest_text.configure(state="disabled")
        self._set_passport_view(
            verdict="Контейнер выбран" if selected_container else "Не проверено",
            status="neutral",
            structure="ожидает проверки",
            signature="ожидает проверки",
            integrity="ожидает проверки",
            fingerprint="не вычислен",
            algorithm="не определён",
            filename=Path(selected_container).name if selected_container else "контейнер не выбран",
        )

    def _show_audit_passport(
        self,
        manifest: dict[str, object],
        structure_status: str,
        signature_status: str,
        integrity_status: str,
        container_hash: str,
        fingerprint: str,
        verdict: str,
        conclusion: str,
    ) -> None:
        if "скомпрометирован" in verdict.lower() or "недейств" in signature_status.lower():
            status = "error"
        elif "не " in signature_status.lower() or "некоррект" in structure_status.lower():
            status = "warning"
        else:
            status = "success"
        self._set_passport_view(
            verdict=verdict,
            status=status,
            structure=structure_status,
            signature=signature_status,
            integrity=integrity_status,
            fingerprint=fingerprint or "не вычислен",
            algorithm=str(manifest.get("encryption_algorithm", "не указано")),
            filename=str(manifest.get("original_filename", "не указано")),
        )
        lines = [
            "Паспорт безопасности контейнера",
            "",
            f"Структура контейнера: {structure_status}",
            f"Подпись: {signature_status}",
            f"Целостность: {integrity_status}",
            f"Алгоритм шифрования: {manifest.get('encryption_algorithm', 'не указано')}",
            f"Защита ключа: {manifest.get('key_encryption_algorithm', 'не указано')}",
            f"Подпись контейнера: {manifest.get('signature_algorithm', 'не указано')}",
            f"Исходный файл: {manifest.get('original_filename', 'не указано')}",
            f"Размер файла: {self._format_size(manifest.get('original_size'))}",
            f"Дата создания контейнера: {manifest.get('created_at', 'не указано')}",
            f"SHA-256 контейнера: {container_hash or 'не вычислен'}",
            f"Короткий отпечаток: {fingerprint or 'не вычислен'}",
            "",
            f"Итоговый вердикт: {verdict}",
            f"Вывод: {conclusion}",
        ]
        self.manifest_text.configure(state="normal")
        self.manifest_text.delete("1.0", END)
        self.manifest_text.insert(END, "\n".join(lines))
        self.manifest_text.configure(state="disabled")

    def _save_verification_report(self) -> None:
        container = self.container_file_var.get().strip()
        if not container:
            self._show_warning("Недостаточно данных", "Не выбран файл контейнера.", log_area="open")
            return

        report_data = self._current_report_for_container(container)
        manifest: dict[str, object] = {}
        manifest_error = ""

        if report_data:
            manifest = dict(report_data.get("manifest", {}))
        else:
            try:
                manifest = read_manifest(container)
            except Exception as exc:
                manifest_error = self._friendly_error_message(exc)

        initial_name = f"{Path(container).stem}_report.txt"
        output = filedialog.asksaveasfilename(
            title="Сохранить отчёт проверки безопасности",
            defaultextension=".txt",
            initialfile=initial_name,
            filetypes=[("Текстовый отчёт", "*.txt"), ("Все файлы", "*.*")],
        )
        if not output:
            return

        try:
            report_text = self._format_report_text(
                container=container,
                manifest=manifest,
                report_data=report_data,
                manifest_error=manifest_error,
            )
            Path(output).write_text(report_text, encoding="utf-8")
            self._log_open(f"Отчёт проверки безопасности сохранён: {output}", level="success")
            messagebox.showinfo("Отчёт проверки безопасности", f"Отчёт сохранён:\n{output}")
        except Exception as exc:
            self._show_error("Не удалось сохранить отчёт проверки безопасности", exc, log_area="open")

    def _create_tampered_container(self) -> None:
        source = self.container_file_var.get().strip()
        if not source or not Path(source).is_file():
            source = filedialog.askopenfilename(
                title="Выберите контейнер .sdoc для создания теста подмены",
                initialfile=Path(self.container_file_var.get()).name if self.container_file_var.get() else "",
                filetypes=[("SecureDoc container", "*.sdoc"), ("Все файлы", "*.*")],
            )
        if not source:
            return

        try:
            self._set_busy("Создание ложного контейнера...")
            tampered_path = create_tampered_container(source)
            self._log_open(
                "Создан контейнер с подменой. Исходный выбранный контейнер в поле .sdoc не менялся.",
                level="success",
            )
            self._log_open(f"Контейнер с подменой: {tampered_path}", level="success")
            messagebox.showinfo(
                "Тест подмены контейнера",
                "Контейнер с подменой создан.\n\n"
                f"{tampered_path}",
            )
        except Exception as exc:
            self._show_error("Не удалось создать тест подмены контейнера", exc, log_area="open")
        finally:
            self._set_ready()

    def _show_about(self) -> None:
        messagebox.showinfo(
            "О программе",
            "SecureDoc\n\n"
            "Назначение: защита электронных документов.\n\n"
            "Используемые алгоритмы:\n"
            "AES-256-GCM, RSA-OAEP, RSA-PSS, SHA-256.\n\n"
            f"Версия приложения: {APP_VERSION}\n\n"
            "Приложение предназначено для формирования защищённого контейнера "
            "электронного документа, проверки его целостности, подписи и "
            "восстановления исходных данных.",
        )

    def _make_report_data(
        self,
        container: str,
        manifest: dict[str, object],
        signature_result: str,
        integrity_status: str,
        conclusion: str,
        container_hash: str = "",
        fingerprint: str = "",
        verdict: str = "",
    ) -> dict[str, object]:
        return {
            "checked_at": self._now_text(),
            "container_path": str(Path(container).resolve()),
            "manifest": manifest,
            "signature_result": signature_result,
            "integrity_status": integrity_status,
            "conclusion": conclusion,
            "container_hash": container_hash,
            "fingerprint": fingerprint,
            "verdict": verdict,
        }

    def _current_report_for_container(self, container: str) -> dict[str, object] | None:
        if not self.last_verification_report:
            return None

        current = str(Path(container).resolve())
        report_container = str(self.last_verification_report.get("container_path", ""))
        if current == report_container:
            return self.last_verification_report
        return None

    def _format_report_text(
        self,
        container: str,
        manifest: dict[str, object],
        report_data: dict[str, object] | None,
        manifest_error: str = "",
    ) -> str:
        if report_data:
            checked_at = str(report_data.get("checked_at", ""))
            signature_result = str(report_data.get("signature_result", ""))
            integrity_status = str(report_data.get("integrity_status", ""))
            conclusion = str(report_data.get("conclusion", ""))
            container_hash = str(report_data.get("container_hash", ""))
            fingerprint = str(report_data.get("fingerprint", ""))
            verdict = str(report_data.get("verdict", ""))
        else:
            checked_at = "Проверка безопасности контейнера не выполнялась"
            signature_result = "Проверка подписи не выполнялась"
            integrity_status = "Не определён"
            conclusion = "Для заключения выполните проверку безопасности контейнера."
            container_hash = ""
            fingerprint = ""
            verdict = "Не определён"

        if manifest_error:
            conclusion = f"{conclusion}\nМетаданные контейнера прочитать не удалось: {manifest_error}"

        return "\n".join(
            [
                "Отчёт проверки безопасности защищённого контейнера SecureDoc",
                f"Дата формирования отчёта: {self._now_text()}",
                f"Дата и время проверки: {checked_at}",
                "",
                f"Имя контейнера: {Path(container).name}",
                f"Путь к контейнеру: {container}",
                f"Имя исходного файла: {manifest.get('original_filename', 'не указано')}",
                f"Размер исходного файла: {manifest.get('original_size', 'не указан')}",
                f"SHA-256 контейнера: {container_hash or 'не вычислен'}",
                f"Короткий отпечаток: {fingerprint or 'не вычислен'}",
                "",
                "Используемые алгоритмы:",
                f"Шифрование: {manifest.get('encryption_algorithm', 'не указано')}",
                f"Защита ключа: {manifest.get('key_encryption_algorithm', 'не указано')}",
                f"Цифровая подпись: {manifest.get('signature_algorithm', 'не указано')}",
                "Хеширование: SHA-256",
                "",
                f"Результат проверки подписи: {signature_result}",
                f"Статус целостности: {integrity_status}",
                f"Итоговый вердикт: {verdict}",
                f"Краткое заключение: {conclusion}",
                "",
            ]
        )

    def _clear_log(self, widget: tk.Text) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", END)
        widget.configure(state="disabled")
        self._write_log(widget, "Журнал очищен.", level="info")

    def _save_log(self, widget: tk.Text) -> None:
        text = widget.get("1.0", END).strip()
        if not text:
            self._write_log(widget, "Журнал пуст, сохранять нечего.", level="error")
            messagebox.showwarning("Сохранение журнала", "Журнал пуст, сохранять нечего.")
            return

        initial_name = f"securedoc_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        output = filedialog.asksaveasfilename(
            title="Сохранить журнал операций",
            defaultextension=".txt",
            initialfile=initial_name,
            filetypes=[("Текстовый файл", "*.txt"), ("Все файлы", "*.*")],
        )
        if not output:
            return

        try:
            Path(output).write_text(text + "\n", encoding="utf-8")
            self._write_log(widget, f"Журнал сохранён: {output}", level="success")
            messagebox.showinfo("Сохранение журнала", f"Журнал сохранён:\n{output}")
        except Exception as exc:
            self._show_error("Не удалось сохранить журнал", exc, log_area="both")

    def _log_create(self, message: str, level: str = "info") -> None:
        self._write_log(self.create_log, message, level=level)

    def _log_open(self, message: str, level: str = "info") -> None:
        self._write_log(self.open_log, message, level=level)

    def _write_log(self, widget: tk.Text, message: str, level: str = "info") -> None:
        labels = {
            "info": "ИНФО",
            "success": "УСПЕХ",
            "error": "ОШИБКА",
        }
        label = labels.get(level, "ИНФО")
        timestamp = self._now_text()
        lines = message.splitlines() or [message]

        widget.configure(state="normal")
        for line in lines:
            widget.insert(END, f"[{timestamp}] [{label}] {line}\n")
        widget.see(END)
        widget.configure(state="disabled")

    def _set_busy(self, status: str) -> None:
        self.status_var.set(status)
        self.root.configure(cursor="watch")
        self.root.update_idletasks()

    def _set_ready(self) -> None:
        self.status_var.set("Готово")
        self.root.configure(cursor="")
        self.root.update_idletasks()

    def _show_warning(self, title: str, message: str, log_area: str = "both") -> None:
        self._log_to_area(message, level="error", log_area=log_area)
        messagebox.showwarning(title, message)

    def _show_error(self, title: str, exc: Exception, log_area: str = "both") -> None:
        message = self._friendly_error_message(exc)
        self._log_to_area(message, level="error", log_area=log_area)
        messagebox.showerror(title, message)

    def _friendly_error_message(self, exc: Exception) -> str:
        text = str(exc).strip()
        if isinstance(exc, ContainerError):
            return text or "Ошибка обработки контейнера."
        return text or "Произошла неизвестная ошибка."

    def _log_to_area(self, message: str, level: str, log_area: str) -> None:
        if log_area in ("create", "both"):
            self._log_create(message, level=level)
        if log_area in ("open", "both"):
            self._log_open(message, level=level)

    def _sha256_file(self, path: str | Path) -> str:
        digest = hashlib.sha256()
        with Path(path).open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _short_fingerprint(self, sha256_value: str) -> str:
        compact = sha256_value.upper()[:16]
        return "-".join(compact[index:index + 4] for index in range(0, len(compact), 4))

    def _format_size(self, size: object) -> str:
        try:
            value = int(size)
        except (TypeError, ValueError):
            return "не указан"

        if value < 1024:
            return f"{value} байт"
        if value < 1024 * 1024:
            return f"{value / 1024:.1f} КБ"
        return f"{value / (1024 * 1024):.2f} МБ"

    def _now_text(self) -> str:
        return datetime.now().strftime("%d.%m.%Y %H:%M:%S")
