# AI Security & Forensics Assistant

Локальный ИИ-ассистент для инженера по информационной безопасности, DFIR и SOC.

Проект помогает анализировать инциденты, строить гипотезы, формировать timeline, извлекать IOC, сопоставлять активность с MITRE ATT&CK, разрабатывать Sigma/YARA-правила и готовить отчёты по реагированию.

Ассистент работает локально через Ollama.

## Возможности

- Первичный триаж инцидентов
- Анализ подозрительных процессов и командных строк
- Построение предварительного timeline
- Выделение IOC и проверяемых гипотез
- Маппинг активности на MITRE ATT&CK
- Предложение Sigma- и YARA-правил
- Поддержка DFIR-отчётов
- Автоматизация задач SecOps на Python, PowerShell и Bash
- Помощь с Docker Compose и GitLab CI

## Быстрый старт

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
ollama pull qwen3-codex:16k
python3 assistant.py
