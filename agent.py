import os

from ollama import ResponseError, chat

from tools import build_timeline, events_to_text, extract_iocs

MODEL = os.getenv("OLLAMA_MODEL", "qwen3-codex:16k")

SYSTEM_PROMPT = """Ты — ассистент инженера по информационной безопасности.
Помогаешь разбирать учебный инцидент по журналу событий.

SYSTEM_PROMPT = """Ты — ассистент инженера по информационной безопасности.
Помогаешь разбирать учебный инцидент по журналу событий.

Правила:
- Не выдумывай события, IP, хеши и имена процессов.
- Опирайся только на переданные события и список IOC.
- Не называй IP-адрес или домен подозрительным без доказательств в журнале.
- Любое предположение о цели действий формулируй как гипотезу.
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
    answer = ask(question, f"{context}\n\nНайденные IOC:\n{ioc_text}")
    return {"timeline": timeline, "iocs": iocs, "answer": answer}
