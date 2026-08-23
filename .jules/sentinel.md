## 2023-10-25 - [CRITICAL] Stored XSS via Streamlit unsafe_allow_html
**Vulnerability:** User-controlled log data (e.g., username, IP) is directly interpolated into `st.markdown(..., unsafe_allow_html=True)` templates without HTML escaping. This leads to Stored XSS if attackers inject payloads into log fields.
**Learning:** Streamlit's `unsafe_allow_html=True` bypasses default XSS protections. When building custom UI components with f-strings, all dynamic variables sourced from data must be manually escaped.
**Prevention:** Always use `html.escape()` on any variable inserted into HTML strings rendered by Streamlit, specifically strictly at the UI rendering layer to avoid polluting the data models.
