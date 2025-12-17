# streamlit_app.py
import streamlit as st
from engine.parsers import parse_log
from engine.rules import apply_rules          # ✅ FIXED
from engine.correlator import correlate
from engine.learner import Learner
from storage import init_db, insert_event, insert_alert, fetch_alerts, fetch_events_for_alert

import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt

st.set_page_config(page_title="Stini-IR SOC Dashboard", layout="wide")
st.title("Mini-IR SOC Dashboard")

# init DB and learner
init_db()
learner = Learner()

col1, col2 = st.columns([1, 3])

# ================= LEFT COLUMN =================
with col1:
    st.header("Ingest logs")

    uploaded = st.file_uploader(
        "Upload a log file (apache/auth/firewall CSV)",
        type=["log", "txt", "csv"],
        accept_multiple_files=False
    )

    if uploaded:
        text = uploaded.read().decode("utf-8", errors="ignore")
        lines = text.splitlines()
        ingested = 0
        new_alerts = []

        for line in lines:
            ev = parse_log(line)
            if not ev:
                continue

            insert_event(ev)
            ingested += 1

            alerts_found = apply_rules(ev)   # ✅ FIXED
            for a in alerts_found:
                learner.bump(a["type"])
                a["priority_score"] = learner.score(a["type"], base=1.0)
                insert_alert(a)
                new_alerts.append(a)

        st.success(
            f"Ingested {ingested} parsed lines. Generated {len(new_alerts)} new alerts."
        )

        if new_alerts:
            st.json(new_alerts)

    st.markdown("---")
    st.header("Samples")

    if st.button("Load sample logs into DB"):
        try:
            import sample_logs.generate_sample_logs as sg
            lines = sg.generate_sample(200)

            for line in lines:
                ev = parse_log(line)
                if not ev:
                    continue

                insert_event(ev)

                alerts_found = apply_rules(ev)   # ✅ FIXED
                for a in alerts_found:
                    learner.bump(a["type"])
                    a["priority_score"] = learner.score(a["type"], base=1.0)
                    insert_alert(a)

            st.success("Sample logs ingested successfully.")

        except Exception as e:
            st.error("Could not load sample generator: " + str(e))


# ================= RIGHT COLUMN =================
with col2:
    st.header("Alerts (latest)")

    alerts = fetch_alerts(500)

    if not alerts:
        st.info("No alerts yet. Ingest logs to generate alerts.")
    else:
        df = pd.DataFrame([
            {
                "alert_id": a["alert_id"],
                "type": a["type"],
                "severity": a["severity"],
                "priority": round(a.get("priority_score", 0), 2),
                "first_seen": a["first_seen"],
                "last_seen": a["last_seen"],
                "ips": ", ".join(a.get("ips", [])),
                "users": ", ".join(a.get("users", []))
            }
            for a in alerts
        ])

        st.dataframe(df)

    st.markdown("### Correlation graph")
    groups = correlate(alerts)
    st.write(f"Found {len(groups)} correlated groups.")

    if groups:
        g = nx.Graph()

        for a in alerts:
            aid = a["alert_id"]
            g.add_node(aid, kind="alert")

            for ip in a.get("ips", []):
                g.add_node(ip, kind="ip")
                g.add_edge(aid, ip)

            for u in a.get("users", []):
                g.add_node(u, kind="user")
                g.add_edge(aid, u)

        plt.figure(figsize=(8, 6))
        pos = nx.spring_layout(g, seed=42)

        node_colors = []
        for _, data in g.nodes(data=True):
            if data["kind"] == "ip":
                node_colors.append("orange")
            elif data["kind"] == "user":
                node_colors.append("green")
            else:
                node_colors.append("red")

        nx.draw(
            g,
            pos,
            with_labels=True,
            node_color=node_colors,
            node_size=500,
            font_size=8
        )

        st.pyplot(plt.gcf())

    st.markdown("### Alert stats")
    if alerts:
        df_types = pd.Series([a["type"] for a in alerts]).value_counts()
        st.bar_chart(df_types)


# ================= ALERT DETAILS =================
st.markdown("---")
st.markdown("#### View alert details")

aid = st.text_input("Enter Alert ID")

if aid:
    all_alerts = fetch_alerts(1000)
    a = next((x for x in all_alerts if x["alert_id"] == aid), None)

    if not a:
        st.error("Alert not found")
    else:
        st.json(a)
        evs = fetch_events_for_alert(a)
        st.write("Related events:")
        for e in evs:
            st.code(e["raw"])
