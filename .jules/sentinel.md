
## 2024-05-18 - Stored XSS via st.markdown(unsafe_allow_html=True)
**Vulnerability:** Log data fields and user inputs were directly injected into HTML strings rendered by Streamlit using `st.markdown(..., unsafe_allow_html=True)`. This could allow an attacker to craft log entries (e.g. usernames, IPs, or descriptions) containing malicious scripts that execute in the analyst's browser.
**Learning:** Streamlit's `unsafe_allow_html=True` bypasses default sanitization. Any dynamic data interpolated into such strings must be manually sanitized. Additionally, directly indexing dynamic dicts for these fields leads to application crashes via `KeyError`.
**Prevention:** Always use `html.escape()` and safe dictionary access (e.g., `.get()`) when injecting untrusted or dynamic data into HTML markup rendered via Streamlit's `unsafe_allow_html`.
