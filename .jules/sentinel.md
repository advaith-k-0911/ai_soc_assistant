# Sentinel Journal

## 2024-05-20 - Streamlit XSS via `unsafe_allow_html` and KeyError Prevention
**Vulnerability:** XSS and Application Crash (KeyError). `st.markdown(..., unsafe_allow_html=True)` was directly interpolating unsanitized alert data. Also, direct dictionary indexing (e.g., `alert['src_ip']`) on loosely structured log alerts was causing `KeyError` exceptions when parsing malformed or unexpected log structures.
**Learning:** In Streamlit, UI elements that use `unsafe_allow_html=True` represent a strict boundary where data must be properly escaped before rendering. Furthermore, when rendering log data in UI components, always use safe dictionary access (`.get()`) instead of direct indexing because logs can be malformed, and a missing key should gracefully degrade rather than crashing the entire app component.
**Prevention:**
1. Always apply `html.escape(str(data))` immediately before interpolating data into `st.markdown` with `unsafe_allow_html=True`. Do not mutate data at the logic layer, do it strictly at the UI rendering layer.
2. Consistently use `alert.get('key', '')` instead of `alert['key']` for dynamic log and alert data parsing in UI components.
