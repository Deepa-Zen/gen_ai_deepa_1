"""Streamlit interactive web application for IntraSocial (LAN-based internal social platform)."""

from __future__ import annotations

import asyncio
import html
from datetime import datetime
from typing import Any, Dict, List

import httpx
import streamlit as st

from app.config import settings
from app.models.entities import VALID_CATEGORIES
from app.security.crypto import (
    decrypt_direct_message,
    encrypt_direct_message,
    generate_encrypted_keypair,
    unlock_private_key,
)
from app.services.async_client import AsyncIntraSocialClient
from app.ui.styles import CUSTOM_CSS

st.set_page_config(
    page_title="IntraSocial | Internal LAN Platform",
    layout="centered",
    initial_sidebar_state="collapsed",
)
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

DEPARTMENTS = ["All", "General", "Engineering", "Operations", "Security", "Product", "Finance"]
PROFILE_DEPARTMENTS = [d for d in DEPARTMENTS if d != "All"]


def _run_async(coro: Any) -> Any:
    """Execute an async coroutine cleanly inside Streamlit's synchronous rerun loop."""
    return asyncio.run(coro)


def _initials(name: str) -> str:
    """Return 1-2 uppercase monogram initials for avatar badges."""
    parts = [p for p in (name or "").strip().split() if p]
    if not parts:
        return "IS"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _format_ts(iso_str: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y %H:%M UTC")
    except Exception:
        return iso_str


def _api_headers() -> Dict[str, str]:
    token = st.session_state.get("access_token")
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _api_request(method: str, path: str, **kwargs: Any) -> httpx.Response:
    url = f"{settings.api_base_url}{path}"
    with httpx.Client(timeout=20.0, trust_env=False) as client:
        return client.request(method, url, headers=_api_headers(), **kwargs)


def _clear_session() -> None:
    for key in [
        "access_token",
        "current_user",
        "private_key_b64",
        "feed_limit",
        "selected_peer",
    ]:
        st.session_state.pop(key, None)


def _render_header(user: Dict[str, Any] | None = None) -> None:
    lan_url = f"http://{settings.lan_ip}:{settings.ui_port}"
    if user:
        role_badge = html.escape(user["role"].upper())
        uname = html.escape(user["display_name"])
        fp = html.escape(user.get("key_fingerprint", ""))
        right_html = (
            f"<div class='intra-status-row'>"
            f"<span class='intra-pill'><span class='intra-dot-online'></span>LAN ONLINE</span>"
            f"<span class='intra-pill'>{uname}</span>"
            f"<span class='intra-pill'>{role_badge}</span>"
            f"<span class='intra-pill'>KEY {fp}</span>"
            f"</div>"
        )
    else:
        right_html = (
            f"<div class='intra-status-row'>"
            f"<span class='intra-pill'><span class='intra-dot-online'></span>LAN: {html.escape(lan_url)}</span>"
            f"</div>"
        )

    st.markdown(
        f"""
        <div class="intra-topbar">
            <div class="intra-brand-wrap">
                <div class="intra-logo-box">IS</div>
                <div>
                    <div class="intra-brand">IntraSocial</div>
                    <div class="intra-subtitle">Private LAN Collaboration &amp; Encrypted Messaging</div>
                </div>
            </div>
            {right_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_auth_view() -> None:
    _render_header(None)

    st.markdown(
        """
        <div class="auth-feature-grid">
            <div class="auth-feature-item">
                <div class="auth-feature-title">LAN-Only Network</div>
                <div class="auth-feature-desc">Hosted locally with zero external cloud dependencies.</div>
            </div>
            <div class="auth-feature-item">
                <div class="auth-feature-title">End-to-End Encrypted</div>
                <div class="auth-feature-desc">X25519 + AES-256-GCM direct messages unlocked only in your session.</div>
            </div>
            <div class="auth-feature-item">
                <div class="auth-feature-title">Role-Based Control</div>
                <div class="auth-feature-desc">Signed bearer sessions, rate limits, and security audit logs.</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form"):
            st.markdown("**Sign in to your organization workspace**")
            username = st.text_input("Username", placeholder="e.g. alice.chen")
            password = st.text_input("Password", type="password", placeholder="Minimum 8 characters")
            submitted = st.form_submit_button("Sign In", use_container_width=True, type="primary")

        if submitted:
            if not username.strip() or not password:
                st.error("Please enter both username and password.")
            else:
                try:
                    resp = _api_request(
                        "POST",
                        "/api/v1/auth/login",
                        json={"username": username.strip().lower(), "password": password},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        user_obj = data["user"]
                        priv_b64 = unlock_private_key(
                            user_obj["encrypted_private_key_json"], password
                        )
                        st.session_state["access_token"] = data["access_token"]
                        st.session_state["current_user"] = user_obj
                        st.session_state["private_key_b64"] = priv_b64
                        st.session_state["feed_limit"] = settings.default_feed_batch_size
                        st.rerun()
                    else:
                        detail = resp.json().get("detail", "Authentication failed.")
                        st.error(detail)
                except Exception as exc:
                    st.error(f"Unable to reach IntraSocial API server: {exc}")

        with st.expander("Starter LAN Demo Accounts"):
            st.markdown(
                """
                - **Administrator**: `alice.chen` / `AdminPass123!`
                - **Member**: `marcus.reed` / `MemberPass123!`
                """
            )

    with tab_register:
        with st.form("register_form"):
            st.markdown("**Create a new LAN account with local E2EE key generation**")
            col_u1, col_u2 = st.columns(2)
            with col_u1:
                r_username = st.text_input("Username", placeholder="3-32 chars, e.g. priya.nair")
            with col_u2:
                r_display = st.text_input("Full Name", placeholder="e.g. Priya Nair")

            col1, col2 = st.columns(2)
            with col1:
                r_dept = st.selectbox("Department", PROFILE_DEPARTMENTS)
            with col2:
                r_title = st.text_input("Job Title", value="Team Member")

            r_bio = st.text_area("Short Bio", max_chars=280, height=70, placeholder="Role or team focus")
            col_p1, col_p2 = st.columns(2)
            with col_p1:
                r_password = st.text_input("Password (min 8 chars)", type="password")
            with col_p2:
                r_confirm = st.text_input("Confirm Password", type="password")
            reg_submitted = st.form_submit_button(
                "Generate E2EE Keys and Register", use_container_width=True, type="primary"
            )

        if reg_submitted:
            if r_password != r_confirm:
                st.error("Passwords do not match.")
            elif len(r_password) < 8:
                st.error("Password must be at least 8 characters.")
            else:
                try:
                    bundle = generate_encrypted_keypair(r_password)
                    resp = _api_request(
                        "POST",
                        "/api/v1/auth/register",
                        json={
                            "username": r_username.strip().lower(),
                            "password": r_password,
                            "display_name": r_display.strip() or r_username.strip(),
                            "department": r_dept,
                            "title": r_title.strip() or "Team Member",
                            "bio": r_bio.strip(),
                            "public_key_b64": bundle.public_key_b64,
                            "encrypted_private_key_json": bundle.encrypted_private_key_json,
                        },
                    )
                    if resp.status_code == 201:
                        data = resp.json()
                        priv_b64 = unlock_private_key(
                            data["user"]["encrypted_private_key_json"], r_password
                        )
                        st.session_state["access_token"] = data["access_token"]
                        st.session_state["current_user"] = data["user"]
                        st.session_state["private_key_b64"] = priv_b64
                        st.session_state["feed_limit"] = settings.default_feed_batch_size
                        st.rerun()
                    else:
                        st.error(resp.json().get("detail", "Registration failed."))
                except Exception as exc:
                    st.error(f"Registration error: {exc}")


def _render_feed_tab(me: Dict[str, Any], feed_data: Dict[str, Any]) -> None:
    # Inline composer
    with st.expander("Compose New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            col_t, col_c = st.columns([3, 1])
            with col_t:
                p_title = st.text_input("Title", max_chars=140, placeholder="Concise summary of your update")
            with col_c:
                p_cat = st.selectbox("Category", sorted(VALID_CATEGORIES))
            p_body = st.text_area("Message", max_chars=4000, height=110, placeholder="Share updates, announcements, or notes with your LAN team...")
            p_pinned = False
            if me.get("role") == "admin":
                p_pinned = st.checkbox("Pin post to top of feed (Admin)")
            post_btn = st.form_submit_button("Publish Post", use_container_width=True, type="primary")

        if post_btn:
            if not p_title.strip() or not p_body.strip():
                st.warning("Both title and message body are required.")
            else:
                res = _api_request(
                    "POST",
                    "/api/v1/posts",
                    json={
                        "title": p_title.strip(),
                        "body": p_body.strip(),
                        "category": p_cat,
                        "is_pinned": p_pinned,
                    },
                )
                if res.status_code == 201:
                    st.success("Post published.")
                    st.rerun()
                else:
                    st.error(res.json().get("detail", "Failed to publish post."))

    items: List[Dict[str, Any]] = feed_data.get("items", [])
    if not items:
        st.info("No posts match the current filters. Adjust filters above or publish a new update.")
        return

    for post in items:
        pinned_tag = "<span class='intra-pill intra-pill-amber'>PINNED</span> " if post["is_pinned"] else ""
        cat_tag = f"<span class='intra-pill intra-pill-blue'>{html.escape(post['category'])}</span>"
        author = html.escape(post["author_display_name"])
        uname = html.escape(post["author_username"])
        dept = html.escape(post["department"])
        ts = html.escape(_format_ts(post["created_at"]))
        title = html.escape(post["title"])
        body = html.escape(post["body"])
        initials = html.escape(_initials(post["author_display_name"]))
        pinned_bar = (
            "border-left: 4px solid #1D4ED8; padding-left: 0.75rem;" if post["is_pinned"] else ""
        )

        with st.container(border=True):
            st.markdown(
                f"""
                <div style="{pinned_bar}">
                    <div class="intra-card-header">
                        <div class="intra-author-block">
                            <div class="intra-avatar intra-avatar-accent">{initials}</div>
                            <div>
                                <div class="intra-author-name">{author} <span class="intra-meta">(@{uname})</span></div>
                                <div class="intra-meta">{dept} &middot; {ts}</div>
                            </div>
                        </div>
                        <div>{pinned_tag}{cat_tag}</div>
                    </div>
                    <div class="intra-post-title">{title}</div>
                    <div class="intra-post-body">{body}</div>
                </div>
                <hr class="intra-divider" />
                """,
                unsafe_allow_html=True,
            )

            liked_by_me = me["username"] in post.get("likes", [])
            like_label = f"Liked ({post['like_count']})" if liked_by_me else f"Like ({post['like_count']})"
            like_type = "primary" if liked_by_me else "secondary"
            can_delete = me.get("role") == "admin" or me["username"] == post["author_username"]

            comm_state_key = f"open_comments_{post['id']}"
            show_comments = st.session_state.get(comm_state_key, False)

            with st.container(horizontal=True, gap="small", horizontal_alignment="left", wrap=True):
                if st.button(
                    like_label,
                    key=f"like_{post['id']}",
                    type=like_type,
                    icon=":material/thumb_up:",
                ):
                    _api_request("POST", f"/api/v1/posts/{post['id']}/like")
                    st.rerun()

                if st.button(
                    f"Comments ({post['comment_count']})",
                    key=f"comm_btn_{post['id']}",
                    type="primary" if show_comments else "secondary",
                    icon=":material/chat_bubble_outline:",
                ):
                    st.session_state[comm_state_key] = not show_comments
                    st.rerun()

                if can_delete:
                    if st.button(
                        "Delete",
                        key=f"del_{post['id']}",
                        type="tertiary",
                        icon=":material/delete_outline:",
                    ):
                        _api_request("DELETE", f"/api/v1/posts/{post['id']}")
                        st.rerun()

            if show_comments:
                c_res = _api_request("GET", f"/api/v1/posts/{post['id']}/comments")
                if c_res.status_code == 200:
                    comments = c_res.json()
                    if comments:
                        for c in comments:
                            c_author = html.escape(c["author_display_name"])
                            c_ts = html.escape(_format_ts(c["created_at"]))
                            c_body = html.escape(c["body"])
                            st.markdown(
                                f"<div class='intra-comment'>"
                                f"<div class='intra-meta'><strong>{c_author}</strong> &middot; {c_ts}</div>"
                                f"<div style='font-size:0.88rem;color:#1E293B;margin-top:0.15rem;'>{c_body}</div>"
                                f"</div>",
                                unsafe_allow_html=True,
                            )
                    else:
                        st.caption("No comments yet.")

                with st.form(f"comment_form_{post['id']}", clear_on_submit=True):
                    c_input = st.text_input("Write a comment", max_chars=1500, key=f"c_in_{post['id']}")
                    c_btn = st.form_submit_button("Post Comment", type="primary")
                if c_btn and c_input.strip():
                    r = _api_request(
                        "POST",
                        f"/api/v1/posts/{post['id']}/comments",
                        json={"body": c_input.strip()},
                    )
                    if r.status_code == 201:
                        st.rerun()
                    else:
                        st.error(r.json().get("detail", "Could not add comment."))

    if feed_data.get("has_more"):
        if st.button("Load Older Posts", use_container_width=True):
            st.session_state["feed_limit"] = st.session_state.get("feed_limit", 10) + 10
            st.rerun()


def _render_messages_tab(
    me: Dict[str, Any], users: List[Dict[str, Any]], client: AsyncIntraSocialClient
) -> None:
    peers = [u for u in users if u["username"] != me["username"]]
    if not peers:
        st.info("No other users are registered on this LAN instance yet.")
        return

    peer_map = {f"{u['display_name']} (@{u['username']}) - {u['department']}": u for u in peers}
    labels = list(peer_map.keys())

    sel_col, ref_col = st.columns([4, 1])
    with sel_col:
        selected_label = st.selectbox("Conversation Recipient", labels, key="dm_peer_select")
    with ref_col:
        st.markdown("<div style='height:1.75rem;'></div>", unsafe_allow_html=True)
        if st.button("Refresh", use_container_width=True, key="dm_refresh"):
            st.rerun()

    peer = peer_map[selected_label]
    peer_initials = html.escape(_initials(peer["display_name"]))

    st.markdown(
        f"""
        <div class="intra-card" style="padding:0.85rem 1rem;">
            <div class="intra-card-header" style="margin-bottom:0;">
                <div class="intra-author-block">
                    <div class="intra-avatar intra-avatar-accent">{peer_initials}</div>
                    <div>
                        <div class="intra-author-name">{html.escape(peer['display_name'])}</div>
                        <div class="intra-meta">{html.escape(peer['title'])} &middot; {html.escape(peer['department'])}</div>
                    </div>
                </div>
                <div class="intra-status-row">
                    <span class="intra-pill intra-pill-green">E2EE VERIFIED</span>
                    <span class="intra-pill intra-pill-light">PEER KEY {html.escape(peer['key_fingerprint'])}</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    show_wire = st.checkbox("Inspect encrypted wire payload (server ciphertext verification)", value=False)

    thread_bundle = _run_async(client.fetch_thread_and_peer_key(peer["username"]))
    raw_messages: List[Dict[str, Any]] = thread_bundle["messages"]
    peer_pub_b64: str = thread_bundle["peer_key"]["public_key_b64"]
    my_priv_b64: str = st.session_state.get("private_key_b64", "")

    if not raw_messages:
        st.markdown(
            "<div class='dm-thread-box'><div class='intra-meta'>No encrypted messages yet. Messages are encrypted on your device before transmission.</div></div>",
            unsafe_allow_html=True,
        )
    else:
        bubbles_html: List[str] = ["<div class='dm-thread-box'>"]
        for m in raw_messages:
            _ok, plaintext = decrypt_direct_message(
                ciphertext_b64=m["ciphertext_b64"],
                nonce_b64=m["nonce_b64"],
                sender_username=m["sender_username"],
                recipient_username=m["recipient_username"],
                viewer_private_key_b64=my_priv_b64,
                peer_public_key_b64=peer_pub_b64,
            )
            is_self = m["sender_username"] == me["username"]
            css_cls = "dm-row-self" if is_self else "dm-row-peer"
            sender_label = "You" if is_self else peer["display_name"]
            ts = _format_ts(m["created_at"])

            wire_html = ""
            if show_wire:
                wire_html = (
                    f"<div class='dm-wire-box'>"
                    f"CIPHERTEXT: {html.escape(m['ciphertext_b64'])}<br/>"
                    f"NONCE: {html.escape(m['nonce_b64'])}"
                    f"</div>"
                )

            bubbles_html.append(
                f"""
                <div class="{css_cls}">
                    <div class="intra-meta"><strong>{html.escape(sender_label)}</strong> &middot; {html.escape(ts)}</div>
                    <div class="intra-post-body" style="margin-top:0.2rem;">{html.escape(plaintext)}</div>
                    {wire_html}
                </div>
                """
            )
        bubbles_html.append("</div>")
        st.markdown("".join(bubbles_html), unsafe_allow_html=True)

    with st.form("send_dm_form", clear_on_submit=True):
        dm_text = st.text_area(
            "Encrypted Message",
            height=85,
            max_chars=2000,
            placeholder=f"Write a confidential message to {peer['display_name']}...",
        )
        send_btn = st.form_submit_button("Encrypt and Send", use_container_width=True, type="primary")

    if send_btn:
        if not dm_text.strip():
            st.warning("Enter a message before sending.")
        elif not my_priv_b64:
            st.error("Private key is not unlocked in this session. Please sign in again.")
        else:
            enc = encrypt_direct_message(
                plaintext=dm_text.strip(),
                sender_username=me["username"],
                recipient_username=peer["username"],
                sender_private_key_b64=my_priv_b64,
                recipient_public_key_b64=peer_pub_b64,
            )
            res = _api_request(
                "POST",
                "/api/v1/messages",
                json={
                    "recipient_username": peer["username"],
                    "ciphertext_b64": enc["ciphertext_b64"],
                    "nonce_b64": enc["nonce_b64"],
                    "key_version": 1,
                },
            )
            if res.status_code == 201:
                st.rerun()
            else:
                st.error(res.json().get("detail", "Failed to send encrypted message."))


def _render_directory_tab(me: Dict[str, Any], users: List[Dict[str, Any]]) -> None:
    dept_count = len({u["department"] for u in users})
    st.markdown(
        f"""
        <div class="intra-kpi-grid">
            <div class="intra-kpi-card">
                <div class="intra-kpi-label">LAN Members</div>
                <div class="intra-kpi-value">{len(users)}</div>
            </div>
            <div class="intra-kpi-card">
                <div class="intra-kpi-label">Departments</div>
                <div class="intra-kpi-value">{dept_count}</div>
            </div>
            <div class="intra-kpi-card">
                <div class="intra-kpi-label">Your Role</div>
                <div class="intra-kpi-value">{html.escape(me['role'].upper())}</div>
            </div>
            <div class="intra-kpi-card">
                <div class="intra-kpi-label">DM Encryption</div>
                <div class="intra-kpi-value">AES-256</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("Edit Your Profile", expanded=False):
        with st.form("profile_update_form"):
            p_name = st.text_input("Display Name", value=me["display_name"], max_chars=64)
            col1, col2 = st.columns(2)
            with col1:
                dept_idx = (
                    PROFILE_DEPARTMENTS.index(me["department"])
                    if me["department"] in PROFILE_DEPARTMENTS
                    else 0
                )
                p_dept = st.selectbox("Department", PROFILE_DEPARTMENTS, index=dept_idx)
            with col2:
                p_title = st.text_input("Title", value=me["title"], max_chars=64)
            p_bio = st.text_area("Bio", value=me.get("bio", ""), max_chars=280, height=75)
            save_btn = st.form_submit_button("Save Profile", use_container_width=True, type="primary")

        if save_btn:
            res = _api_request(
                "PATCH",
                "/api/v1/users/me",
                json={
                    "display_name": p_name.strip(),
                    "department": p_dept,
                    "title": p_title.strip(),
                    "bio": p_bio.strip(),
                },
            )
            if res.status_code == 200:
                st.session_state["current_user"] = res.json()
                st.success("Profile updated.")
                st.rerun()
            else:
                st.error(res.json().get("detail", "Profile update failed."))

    st.subheader("Colleague Directory")
    search_user = st.text_input("Search colleagues by name, username, title, or department", "")
    term = search_user.strip().lower()
    filtered_users = [
        u
        for u in users
        if not term
        or term in f"{u['display_name']} {u['username']} {u['department']} {u['title']}".lower()
    ]

    if not filtered_users:
        st.info("No matching colleagues found.")
        return

    for idx in range(0, len(filtered_users), 2):
        cols = st.columns(2)
        for col_idx, u in enumerate(filtered_users[idx : idx + 2]):
            with cols[col_idx]:
                initials = html.escape(_initials(u["display_name"]))
                role_cls = "intra-pill-blue" if u["role"] == "admin" else "intra-pill-light"
                st.markdown(
                    f"""
                    <div class="intra-card">
                        <div class="intra-card-header">
                            <div class="intra-author-block">
                                <div class="intra-avatar">{initials}</div>
                                <div>
                                    <div class="intra-author-name">{html.escape(u['display_name'])}</div>
                                    <div class="intra-meta">@{html.escape(u['username'])}</div>
                                </div>
                            </div>
                            <div>
                                <span class="intra-pill intra-pill-light">{html.escape(u['department'])}</span>
                                <span class="intra-pill {role_cls}">{html.escape(u['role'].upper())}</span>
                            </div>
                        </div>
                        <div class="intra-meta">{html.escape(u['title'])}</div>
                        <div style="font-size:0.86rem;color:#334155;margin:0.4rem 0;">{html.escape(u.get('bio', '') or 'No bio provided.')}</div>
                        <div class="intra-meta">Key Fingerprint: <code>{html.escape(u['key_fingerprint'])}</code></div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


def _render_security_integrations_tab(me: Dict[str, Any], health: Dict[str, Any]) -> None:
    st.subheader("LAN Endpoints & Cryptography")
    lan_ip = health.get("lan_ip", settings.lan_ip)
    ui_port = health.get("ui_port", settings.ui_port)
    api_port = health.get("api_port", settings.api_port)

    st.markdown(
        f"""
        <div class="intra-card">
            <div class="intra-post-body"><strong>Web Interface (LAN):</strong> http://{html.escape(lan_ip)}:{ui_port}
<strong>REST API Docs (OpenAPI):</strong> http://{html.escape(lan_ip)}:{api_port}/docs
<strong>E2EE Protocol:</strong> {html.escape(health.get('e2ee_protocol', 'X25519+HKDF-SHA256+AES-256-GCM'))}
<strong>Your Key Fingerprint:</strong> {html.escape(me.get('key_fingerprint', ''))}
<strong>Private Key Custody:</strong> Unlocked only in local session memory (wrapped at rest with PBKDF2-SHA256 + AES-256-GCM)</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if me.get("role") != "admin":
        st.info("Webhook and inbound integration management requires Administrator privileges.")
        return

    st.subheader("External Integrations & Audit Trail (Admin)")
    res = _api_request("GET", "/api/v1/integrations/status")
    if res.status_code != 200:
        st.error("Unable to load integration settings.")
        return

    data = res.json()
    inbound_key = data["inbound_api_key"]
    st.text_input("Inbound Integration Key (Header: X-Inbound-Key)", value=inbound_key, disabled=True)

    col_i1, col_i2 = st.columns(2)
    with col_i1:
        with st.expander("Test Inbound External Event"):
            with st.form("test_inbound_form"):
                src = st.text_input("Source System", value="LAN-Monitor")
                inc_title = st.text_input("Title", value="Nightly Backup Completed")
                inc_body = st.text_area("Body", value="All internal repositories backed up with zero errors.")
                inc_btn = st.form_submit_button("Send Inbound Event", use_container_width=True, type="primary")
            if inc_btn:
                with httpx.Client(timeout=20.0, trust_env=False) as client:
                    ir = client.post(
                        f"{settings.api_base_url}/api/v1/integrations/inbound",
                        headers={"X-Inbound-Key": inbound_key},
                        json={
                            "source_system": src,
                            "title": inc_title,
                            "body": inc_body,
                            "department": "Operations",
                            "category": "Announcement",
                        },
                    )
                if ir.status_code == 201:
                    st.success("Inbound event published to the main feed.")
                else:
                    st.error(ir.text)

    with col_i2:
        with st.expander("Register Outbound Webhook"):
            with st.form("webhook_form", clear_on_submit=True):
                w_name = st.text_input("Webhook Name", placeholder="e.g. Build-Notifier")
                w_url = st.text_input("Target LAN URL", placeholder="http://192.168.1.50:9000/hook")
                w_evt = st.selectbox("Event Trigger", ["post.created", "all"])
                w_btn = st.form_submit_button("Register Webhook", use_container_width=True, type="primary")
            if w_btn and w_name.strip() and w_url.strip():
                wr = _api_request(
                    "POST",
                    "/api/v1/integrations/webhooks",
                    json={"name": w_name.strip(), "target_url": w_url.strip(), "event_type": w_evt},
                )
                if wr.status_code == 201:
                    st.success("Webhook registered.")
                    st.rerun()
                else:
                    st.error(wr.json().get("detail", "Failed to register webhook."))

    hooks = data.get("webhooks", [])
    if hooks:
        st.markdown("**Active Outbound Webhooks**")
        for h in hooks:
            c1, c2 = st.columns([4, 1])
            with c1:
                st.markdown(
                    f"<div class='intra-card' style='padding:0.65rem 0.9rem;margin-bottom:0.4rem;'>"
                    f"<strong>{html.escape(h['name'])}</strong> &rarr; <code>{html.escape(h['target_url'])}</code> "
                    f"<span class='intra-pill intra-pill-light'>{html.escape(h['event_type'])}</span>"
                    f"</div>",
                    unsafe_allow_html=True,
                )
            with c2:
                if st.button("Remove", key=f"rm_hook_{h['id']}", use_container_width=True):
                    _api_request("DELETE", f"/api/v1/integrations/webhooks/{h['id']}")
                    st.rerun()

    audits = data.get("audit_logs", [])
    if audits:
        with st.expander("Security Audit Log"):
            for a in audits[:15]:
                st.caption(
                    f"{_format_ts(a['created_at'])} | {a['actor']} | {a['action']} | {a['details']}"
                )


def main() -> None:
    token = st.session_state.get("access_token")
    if not token:
        _render_auth_view()
        return

    client = AsyncIntraSocialClient(base_url=settings.api_base_url, token=token)
    try:
        bundle = _run_async(
            client.fetch_dashboard_bundle(
                department=st.session_state.get("filter_dept", "All"),
                category=st.session_state.get("filter_cat", "All"),
                query=st.session_state.get("filter_query", ""),
                offset=0,
                limit=st.session_state.get("feed_limit", settings.default_feed_batch_size),
            )
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 401:
            _clear_session()
            st.warning("Session expired. Please sign in again.")
            st.rerun()
        st.error(f"API error: {exc}")
        return
    except Exception as exc:
        st.error(f"Could not connect to backend API at {settings.api_base_url}: {exc}")
        return

    me = bundle["me"]
    st.session_state["current_user"] = me
    _render_header(me)

    # Mobile-friendly inline utility & filter bar
    f_col1, f_col2, f_col3, f_col4 = st.columns([2.2, 1.3, 1.3, 1.0])
    with f_col1:
        st.text_input(
            "Search",
            key="filter_query",
            placeholder="Search posts by title, keyword, or author",
            label_visibility="collapsed",
        )
    with f_col2:
        st.selectbox(
            "Department",
            DEPARTMENTS,
            key="filter_dept",
            label_visibility="collapsed",
        )
    with f_col3:
        st.selectbox(
            "Category",
            ["All"] + sorted(VALID_CATEGORIES),
            key="filter_cat",
            label_visibility="collapsed",
        )
    with f_col4:
        if st.button("Sign Out", key="top_signout", use_container_width=True):
            _clear_session()
            st.rerun()

    tab_feed, tab_dm, tab_dir, tab_sec = st.tabs(
        ["Feed", "Direct Messages (E2EE)", "Directory & Profile", "Security & Integrations"]
    )
    with tab_feed:
        _render_feed_tab(me, bundle["feed"])
    with tab_dm:
        _render_messages_tab(me, bundle["users"], client)
    with tab_dir:
        _render_directory_tab(me, bundle["users"])
    with tab_sec:
        _render_security_integrations_tab(me, bundle["health"])


if __name__ == "__main__":
    main()
