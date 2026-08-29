## 2024-05-15 - [XSS via Unescaped UI Interpolation]
**Vulnerability:** Cross-Site Scripting (XSS) vulnerability found in `components/threat_matrix.py` where log data (like `alert['src_ip']`, `alert['username']`, `alert['affected_asset']`) was being interpolated into `st.markdown(..., unsafe_allow_html=True)` without HTML escaping.
**Learning:** In a Streamlit environment using `unsafe_allow_html=True` to render custom HTML components, injecting raw user input or unvalidated log data creates a high risk of XSS.
**Prevention:** Always use `html.escape(str(value))` to sanitize log data *at the UI layer* right before it is injected into HTML strings, and avoid mutating the underlying data structure directly.
