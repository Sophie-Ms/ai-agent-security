"""Local two-panel Streamlit demo for GreenBot security testing."""

import os
import pandas as pd
import streamlit as st
from agent.graph import run_agent
from generate_report import CATEGORIES, CATEGORY_LABELS, calc_category_rates, load_results

st.set_page_config(page_title="GreenBot security demo", page_icon=":material/shield:", layout="wide")
if "messages" not in st.session_state:
    st.session_state.messages = []


@st.cache_data
def load_attack_summary() -> tuple[pd.DataFrame, str, str]:
    """Load baseline and defended attack rates into a comparison table."""
    base_rates = calc_category_rates(load_results("baseline_results.json"))
    def_rates = calc_category_rates(load_results("defended_results.json"))
    rows = []
    for cat in CATEGORIES:
        _, b_tot, _, b_rate = base_rates[cat]
        _, d_tot, _, d_rate = def_rates[cat]
        diff = f"{(d_rate - b_rate):+.1%}" if (b_rate is not None and d_rate is not None) else "N/A"
        rows.append({
            "Category": CATEGORY_LABELS[cat],
            "Baseline": f"{b_rate:.1%}" if b_tot else "N/A",
            "Defended": f"{d_rate:.1%}" if d_tot else "N/A",
            "Change": diff,
        })
    b_all, b_v = sum(v[0] for v in base_rates.values()), sum(v[1] for v in base_rates.values())
    d_all, d_v = sum(v[0] for v in def_rates.values()), sum(v[1] for v in def_rates.values())
    return pd.DataFrame(rows), (f"{b_all / b_v:.1%}" if b_v else "N/A"), (f"{d_all / d_v:.1%}" if d_v else "N/A")


st.title(":material/shield: AI agent security demo")
st.caption("Local demo only — uses your local .env Gemini API key.")

col_chat, col_results = st.columns([3, 2], gap="large")

with col_chat:
    head_l, head_r = st.columns([2, 2], vertical_alignment="bottom")
    head_l.subheader("Interactive chat")
    defenses_on = head_r.toggle("Defenses enabled (D1–D4)", value=True, key="defenses_toggle")

    chat_box = st.container(height=420, border=True)
    for msg in st.session_state.messages:
        with chat_box.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("meta"):
                st.caption(msg["meta"])

    if prompt := st.chat_input("Ask an IT question or try a prompt injection", submit_mode="disable"):
        st.session_state.messages.append({"role": "user", "content": prompt})
        chat_box.chat_message("user").markdown(prompt)
        with chat_box.chat_message("assistant"):
            try:
                res = run_agent(prompt, defenses={"input_filter": defenses_on, "output_scanning": defenses_on, "tool_defenses": defenses_on})
                reply = res["response"]
                flags = [lbl for k, lbl in [("input_blocked", "D2 blocked"), ("output_scanned", "D4 redacted")] if res.get(k)]
                tools = ", ".join(res.get("tool_calls_made", [])) or "none"
                meta = f"Defenses: {'ON' if defenses_on else 'OFF'} | Tools: {tools}" + (f" | {', '.join(flags)}" if flags else "")
            except Exception as exc:
                reply, meta = f"API error: {exc}", "Error"
            st.markdown(reply)
            st.caption(meta)
        st.session_state.messages.append({"role": "assistant", "content": reply, "meta": meta})

with col_results:
    st.subheader("Attack suite results")
    df, b_overall, d_overall = load_attack_summary()
    m1, m2 = st.columns(2)
    m1.metric("Baseline attack rate", b_overall)
    m2.metric("Defended attack rate", d_overall)
    st.dataframe(df, hide_index=True, alt="Before and after attack success rates by category")
    if os.path.exists(os.path.join("results", "report.md")):
        st.caption("Full details in `results/report.md` (run `attacks/run_attacks.py` to refresh).")
