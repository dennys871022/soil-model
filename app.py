import base64
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).parent
st.set_page_config(page_title="出土變因分析", layout="wide")
st.markdown("<style>.block-container{padding-top:3.5rem;padding-bottom:0;max-width:100%}</style>", unsafe_allow_html=True)


@st.cache_data(show_spinner=False)
def decrypt(pw: str):
    salt_b64, token = (HERE / "calendar.enc").read_bytes().split(b"\n", 1)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=base64.urlsafe_b64decode(salt_b64), iterations=600000)
    key = base64.urlsafe_b64encode(kdf.derive(pw.encode()))
    try:
        return Fernet(key).decrypt(token).decode("utf-8")
    except InvalidToken:
        return None


PAGES = ["每日出土量變因試算", "出土變因日曆模擬（需密碼）"]
page = st.radio("頁面", PAGES, horizontal=True, label_visibility="collapsed")

if page == PAGES[0]:
    components.html((HERE / "index.html").read_text(encoding="utf-8"), height=2600, scrolling=True)
else:
    html = st.session_state.get("cal_html")
    if html is None:
        with st.form("pw"):
            pw = st.text_input("請輸入密碼", type="password")
            ok = st.form_submit_button("開啟")
        if ok:
            html = decrypt(pw)
            if html is None:
                st.error("密碼錯誤")
            else:
                st.session_state["cal_html"] = html
                st.rerun()
    if html is not None:
        if st.button("登出"):
            del st.session_state["cal_html"]
            st.rerun()
        components.html(html, height=2600, scrolling=True)
