import os

from ollama import ResponseError, chat

from tools import build_timeline, events_to_text, extract_iocs

MODEL = os.getenv("OLLAMA_MODEL", "qwen3-codex:16k")

SYSTEM_PROMPT = """Ты — ассистент инженера по информационной безопасности.
Помогаешь разбирать учебный инцидент по журналу событий.

Правила:
- Разделяй подтверждённые факты, справочные интерпретации и гипотезы.
- Не выдумывай события, IP, хеши и имена процессов.
- Ссылайся только на переданные события и справочные материалы.
- Если данных не хватает, прямо укажи, чего не хватает.
- Не давай окончательных выводов без доказательств.
- Отвечай на русском, кратко и технически.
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
