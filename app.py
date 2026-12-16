import pandas as pd
import streamlit as st

from agent import MODEL, analyze
from tools import parse_events, timeline_to_markdown

st.set_page_config(page_title="AI Security & Forensics Assistant", layout="wide")
st.title("AI Security & Forensics Assistant")
st.caption(f"Локальная модель: {MODEL}")

uploaded = st.file_uploader("Загрузите учебный журнал", type=["csv", "jsonl", "json"])

if "events" not in st.session_state:
    st.session_state.events = []

if uploaded:
    st.session_state.events = parse_events(uploaded.getvalue(), uploaded.name)
    st.success(f"Загружено событий: {len(st.session_state.events)}")
    st.dataframe(pd.DataFrame(st.session_state.events).head(20), use_container_width=True)

question = st.text_area(
    "Вопрос об инциденте",
    value="Что произошло на хосте? Построй хронологию, выдели IOC и подготовь черновик отчёта.",
)

if st.button("Сформировать отчёт", type="primary"):
    if not st.session_state.events:
        st.warning("Сначала загрузите журнал.")
    else:
        with st.spinner("Анализирую журнал..."):
            result = analyze(st.session_state.events, question)

        st.subheader("Хронология")
        st.markdown(timeline_to_markdown(result["timeline"]))

        st.subheader("Индикаторы компрометации")
        if result["iocs"]:
            for name, values in result["iocs"].items():
                st.write(f"**{name}:** {', '.join(values)}")
        else:
            st.write("IOC не найдены.")

        st.subheader("Черновик отчёта")
        st.markdown(result["answer"])

        report = (
            "# Черновик отчёта по инциденту\n\n"
            "## Хронология\n\n"
            f"{timeline_to_markdown(result['timeline'])}\n\n"
            "## IOC\n\n"
            f"{result['iocs']}\n\n"
            "## Выводы ассистента\n\n"
            f"{result['answer']}\n"
        )
        st.download_button("Скачать отчёт", report, file_name="incident_report.md")
