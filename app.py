import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).parent
TW = timezone(timedelta(hours=8))
st.set_page_config(page_title="出土變因分析", layout="wide", initial_sidebar_state="collapsed")
st.markdown("<style>.block-container{padding-top:3.5rem;padding-bottom:0;max-width:100%}</style>", unsafe_allow_html=True)

shared_page = components.declare_component("shared_page", path=str(HERE / "shared_page"))

# ---------- 雲端設定（Google 試算表） ----------
SHEET_TAB = "settings"


@st.cache_resource(show_spinner=False)
def _ws():
    """取得存設定的工作表；Secrets 沒設好就回傳 None（只能看、不能共用）。"""
    try:
        import gspread
        from google.oauth2.service_account import Credentials

        if "connections" in st.secrets and "gsheets" in st.secrets["connections"]:
            # 跟其他系統一樣的 [connections.gsheets] 寫法
            cfg = dict(st.secrets["connections"]["gsheets"])
            url = cfg.pop("spreadsheet")
            for k in ("worksheet", "type_", "ttl", "edit_password", "calendar_password"):
                cfg.pop(k, None)
            if cfg.get("type") != "service_account":
                cfg["type"] = "service_account"
        else:
            cfg = dict(st.secrets["gcp_service_account"])
            url = st.secrets["sheet_url"]
        creds = Credentials.from_service_account_info(
            cfg, scopes=["https://www.googleapis.com/auth/spreadsheets"]
        )
        gc = gspread.authorize(creds)
        sh = gc.open_by_url(url) if str(url).startswith("http") else gc.open_by_key(url)
        try:
            ws = sh.worksheet(SHEET_TAB)
        except gspread.WorksheetNotFound:
            ws = sh.add_worksheet(SHEET_TAB, rows=10, cols=4)
            ws.update(values=[["頁面", "設定(JSON)", "更新時間", "備註"]], range_name="A1:D1")
        return ws
    except Exception as e:  # noqa: BLE001
        st.session_state["_sheet_err"] = str(e)
        return None


def load_state(page_key):
    ws = _ws()
    if ws is None:
        return None, None
    for row in ws.get_all_values()[1:]:
        if row and row[0] == page_key and len(row) > 1 and row[1]:
            return json.loads(row[1]), (row[2] if len(row) > 2 else "")
    return None, None


def save_state(page_key, state):
    ws = _ws()
    if ws is None:
        return False
    now = datetime.now(TW).strftime("%Y-%m-%d %H:%M")
    data = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    keys = [r[0] if r else "" for r in ws.get_all_values()]
    row = keys.index(page_key) + 1 if page_key in keys else len(keys) + 1
    ws.update(values=[[page_key, data, now, ""]], range_name=f"A{row}:D{row}")
    return now


@st.cache_data(show_spinner=False)
def decrypt(pw: str):
    salt_b64, token = (HERE / "calendar.enc").read_bytes().split(b"\n", 1)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=base64.urlsafe_b64decode(salt_b64), iterations=600000)
    key = base64.urlsafe_b64encode(kdf.derive(pw.encode()))
    try:
        return Fernet(key).decrypt(token).decode("utf-8")
    except InvalidToken:
        return None


def secret(name):
    """先找最上層，找不到再找 [connections.gsheets] 底下（放錯位置也讀得到）。"""
    try:
        if name in st.secrets:
            return str(st.secrets[name]).strip()
        g = st.secrets.get("connections", {}).get("gsheets", {})
        if name in g:
            return str(g[name]).strip()
    except Exception:  # noqa: BLE001
        pass
    return None


# ---------- 編輯模式 ----------
with st.sidebar:
    st.markdown("### 編輯模式")
    if st.session_state.get("editor"):
        st.success("編輯中：你的調整會自動存到雲端，所有人重新整理後都會看到。")
        if st.button("離開編輯模式"):
            st.session_state["editor"] = False
            st.session_state.pop("cal_html", None)
            st.rerun()
    else:
        st.caption("一般人可以自己調整變因和理論值試算，但不會存；免計天數只有編輯模式能改。輸入編輯密碼後，調整才會存到雲端。")
        with st.form("edit_login", border=False):
            epw = st.text_input("編輯密碼", type="password")
            go = st.form_submit_button("進入編輯模式")
        if go:
            if epw and epw.strip() == secret("edit_password"):
                st.session_state["editor"] = True
                st.rerun()
            else:
                st.error("編輯密碼錯誤")
    if st.button("重新載入雲端最新設定"):
        for k in list(st.session_state):
            if k.startswith("init_") or k.startswith("saved_"):
                del st.session_state[k]
        st.rerun()
    if _ws() is None:
        st.warning("尚未連上 Google 試算表，設定無法共用。")


def show(page_key, html):
    # 第一次進來才讀雲端，之後同一次瀏覽維持不變（避免畫面一直重載）
    if f"init_{page_key}" not in st.session_state:
        state, ts = load_state(page_key)
        st.session_state[f"init_{page_key}"] = (state, ts, datetime.now().timestamp())
    state, ts, k = st.session_state[f"init_{page_key}"]
    if "init_common" not in st.session_state:
        st.session_state["init_common"] = load_state("common")[0]
    common = st.session_state["init_common"]
    info = st.empty()
    msg = f"雲端設定最後更新：{ts}" if ts else "雲端還沒有存過設定，目前顯示預設值。"
    val = shared_page(html=html, state=state, common=common, ver=str(k), key=f"comp_{page_key}", height=2600,
                      canSave=bool(st.session_state.get("editor")), default=None)
    if st.session_state.get("editor") and val and val.get("state") is not None:
        last = st.session_state.get(f"saved_{page_key}")
        new = json.dumps(val["state"], sort_keys=True)
        base = json.dumps(state, sort_keys=True) if state is not None else None
        if new != (last or base):
            t = save_state(page_key, val["state"])
            if t:
                st.session_state[f"saved_{page_key}"] = new
                msg = f"已存到雲端：{t}"
        # 理論值與對應變因同步到另一版
        c = val.get("common")
        if c is not None and json.dumps(c, sort_keys=True) != json.dumps(st.session_state.get("init_common"), sort_keys=True):
            if save_state("common", c):
                st.session_state["init_common"] = c
                other = "calendar" if page_key == "trial" else "trial"
                st.session_state.pop(f"init_{other}", None)
    info.caption(msg)


editor = bool(st.session_state.get("editor"))
PAGES = ["每日出土量變因試算", "出土變因日曆模擬"]
SHOW_CALENDAR = False  # 日曆版先隱藏（編輯模式也不顯示）；要恢復改成 True
page = st.radio("頁面", PAGES, horizontal=True, label_visibility="collapsed") if (editor and SHOW_CALENDAR) else PAGES[0]

if page == PAGES[0]:
    show("trial", (HERE / "index.html").read_text(encoding="utf-8"))
else:
    html = st.session_state.get("cal_html")
    if html is None:
        key = secret("calendar_password")
        html = decrypt(str(key)) if key else None
        if html is None:
            st.error("日曆版打不開：Secrets 裡的 calendar_password 沒設或不對。")
        else:
            st.session_state["cal_html"] = html
    if html is not None:
        show("calendar", html)
