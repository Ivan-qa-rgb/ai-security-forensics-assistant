import sys

from agent import MODEL, ask
from tools import events_to_text, parse_events

print("AI Security & Forensics Assistant")
print(f"Модель: {MODEL}")
print("Команда 'выход' завершает работу.\n")

context = ""
if len(sys.argv) > 1:
    with open(sys.argv[1], "rb") as handle:
        events = parse_events(handle.read(), sys.argv[1])
    context = events_to_text(events)
    print(f"Загружено событий: {len(events)}\n")

while True:
    question = input("Вы> ").strip()
    if question.lower() in ("выход", "exit"):
        break
    print("\nАссистент>\n" + ask(question, context) + "\n")
