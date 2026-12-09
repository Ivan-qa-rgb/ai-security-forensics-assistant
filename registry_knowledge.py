REGISTRY_KNOWLEDGE = {
    "SYSTEM": {
        "path": r"C:\Windows\System32\config\SYSTEM",
        "purpose": "Службы, драйверы, загрузка, сеть и настройки системы.",
        "incident_checks": [
            "Подозрительные службы и драйверы",
            "Автозапуск через службы",
            "Сетевые адаптеры и конфигурации",
            "USB-устройства и подключённые накопители"
        ]
    },
    "SOFTWARE": {
        "path": r"C:\Windows\System32\config\SOFTWARE",
        "purpose": "Установленные программы и настройки для всех пользователей.",
        "incident_checks": [
            "Run и RunOnce ключи",
            "Установленные программы",
            "Persistence через автозапуск"
        ]
    },
    "SAM": {
        "path": r"C:\Windows\System32\config\SAM",
        "purpose": "Локальные учётные записи.",
        "incident_checks": [
            "Новые локальные пользователи",
            "Необычные учётные записи",
            "Изменения в группах"
        ]
    },
    "SECURITY": {
        "path": r"C:\Windows\System32\config\SECURITY",
        "purpose": "Политики безопасности, аудит и данные безопасности.",
        "incident_checks": [
            "Политики аудита",
            "Группы и привилегии",
            "Изменения, связанные с доступом"
        ]
    },
    "DEFAULT": {
        "path": r"C:\Windows\System32\config\DEFAULT",
        "purpose": "Профиль пользователя по умолчанию.",
        "incident_checks": [
            "Настройки для новых пользователей",
            "Автозапуск в профиле Default"
        ]
    },
    "NTUSER.DAT": {
        "path": r"C:\Users\<username>\NTUSER.DAT",
        "purpose": "Пользовательские настройки, автозапуск и недавние файлы.",
        "incident_checks": [
            "Run и RunOnce для пользователя",
            "RecentDocs",
            "TypedPaths",
            "Подозрительные программы в автозапуске"
        ]
    },
    "USRCLASS.DAT": {
        "path": r"C:\Users\<username>\AppData\Local\Microsoft\Windows\USRCLASS.DAT",
        "purpose": "Данные оболочки Windows, ассоциации файлов и ShellBags.",
        "incident_checks": [
            "ShellBags",
            "Открытые папки",
            "Ассоциации файлов",
            "Контекст действий пользователя"
        ]
    }
}

def get_registry_summary():
    lines = ["Важные кусты реестра Windows для инцидент-респонса:\n"]

    for name, data in REGISTRY_KNOWLEDGE.items():
        lines.append(f"{name}")
        lines.append(f"Путь: {data['path']}")
        lines.append(f"Назначение: {data['purpose']}")
        lines.append("Что проверить:")
        for item in data["incident_checks"]:
            lines.append(f"- {item}")
        lines.append("")

    return "\n".join(lines)



