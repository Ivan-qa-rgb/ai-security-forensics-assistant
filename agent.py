import os

from ollama import ResponseError, chat

from tools import build_timeline, decode_powershell_enc, events_to_text, extract_iocs

MODEL = os.getenv("OLLAMA_MODEL", "qwen3:8b")

SYSTEM_PROMPT = """Ты — ассистент инженера по информационной безопасности.
Помогаешь разбирать учебный инцидент по журналу событий.

Правила:
- Не выдумывай события, IP, хеши и имена процессов.
- Опирайся только на переданные события, список IOC и расшифрованные команды.
- Не называй IP-адрес или домен подозрительным без доказательств в журнале.
- Любое предположение о цели действий формулируй как гипотезу.
- В разделе «Факты» описывай только записанное в строке: команду, процесс, адреса. Не утверждай результат (скачано, выполнено, успешно), если его нет в поле message или другом поле.
- Выполнение одной команды whoami не считай сканированием сети.
- Если данных не хватает, прямо укажи, чего не хватает.
- Отвечай на русском, кратко и технически.

Структура ответа строго такая:

## Факты
Только то, что прямо записано в журнале, с временем и хостом.

## Интерпретации
Что эти события обычно означают, с оговоркой «обычно» или «может».

## Гипотезы
Предположения о цели, которые нужно проверить. Для каждой укажи,
какие данные её подтвердят или опровергнут.

## Чего не хватает
Список недостающих артефактов и событий.
"""


def ask(question: str, context: str = "") -> str:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Контекст журнала:\n{context}\n\nВопрос: {question}",
        },
    ]
    try:
        response = chat(model=MODEL, messages=messages, options={"temperature": 0.2})
        return response.message.content
    except ResponseError as error:
        return (
            f"Ошибка Ollama: {error.error}\n"
            f"Код: {error.status_code}\n\n"
            f"Проверьте имя модели: ollama list\n"
            f"Текущее имя в коде: {MODEL}"
        )
    except Exception as error:
        return f"Неожиданная ошибка: {error}"


def analyze(events: list[dict], question: str) -> dict:
    timeline = build_timeline(events)
    iocs = extract_iocs(events)
    context = events_to_text(timeline)
    ioc_text = "\n".join(f"{k}: {', '.join(v)}" for k, v in iocs.items())
    decoded = decode_powershell_enc(events)
    decoded_text = "\n".join(decoded) if decoded else "нет"
    answer = ask(
        question,
        f"{context}\n\nНайденные IOC:\n{ioc_text}\n\n"
        f"Расшифрованные PowerShell-команды:\n{decoded_text}",
    )
    return {"timeline": timeline, "iocs": iocs, "answer": answer}
