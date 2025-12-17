Stini-IR SOC Dashboard (prototype)

Run:
  pip install -r requirements.txt
  streamlit run streamlit_app.py

Files:
  - main.py: Optional FastAPI backend (ingest/query)
  - engine/: parsers, rules, correlator, learner
  - storage.py: SQLite simple store
  - streamlit_app.py: UI

Sample logs: sample_logs/generate_sample_logs.py
