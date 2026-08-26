## 2024-05-18 - [Cross-Site Scripting (XSS) via Streamlit Markdown interpolation]
**Vulnerability:** Unsanitized user inputs from log files (`username`, `src_ip`, `description`, etc.) were directly interpolated into `st.markdown(..., unsafe_allow_html=True)`, allowing arbitrary JavaScript execution.
**Learning:** In Streamlit, when using `unsafe_allow_html=True`, any interpolated variables MUST be HTML escaped before rendering to prevent XSS. Data processors like Pandas DataFrames should NOT modify their data to sanitize it; it must be handled purely at the UI layer.
**Prevention:** Use `html.escape(str(variable))` for any dynamic user-controlled data being injected into `st.markdown(..., unsafe_allow_html=True)`.
