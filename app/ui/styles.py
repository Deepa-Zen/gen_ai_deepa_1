"""Responsive, mobile-friendly, emoji-free corporate UI design system for Streamlit."""

CUSTOM_CSS = """
<style>
    :root {
        --bg-page: #F1F5F9;
        --bg-card: #FFFFFF;
        --bg-subtle: #F8FAFC;
        --border-subtle: #E2E8F0;
        --border-strong: #CBD5E1;
        --text-primary: #0F172A;
        --text-secondary: #334155;
        --text-muted: #64748B;
        --brand-navy: #0F172A;
        --brand-accent: #1D4ED8;
        --brand-accent-hover: #1E40AF;
        --success-bg: #ECFDF5;
        --success-fg: #065F46;
        --success-border: #A7F3D0;
        --info-bg: #EFF6FF;
        --info-fg: #1E40AF;
        --info-border: #BFDBFE;
        --warn-bg: #FFFBEB;
        --warn-fg: #92400E;
        --warn-border: #FDE68A;
    }

    /* Base page layout */
    .stApp {
        background-color: var(--bg-page);
        color: var(--text-primary);
        font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }

    .block-container {
        max-width: 960px;
        padding-top: 1.5rem;
        padding-bottom: 3.5rem;
        padding-left: 1.15rem;
        padding-right: 1.15rem;
    }

    /* Hide Streamlit default chrome clutter */
    #MainMenu { visibility: hidden; }
    footer { visibility: hidden; }
    header[data-testid="stHeader"] {
        display: none;
    }
    section[data-testid="stSidebar"] {
        display: none;
    }
    button[data-testid="collapsedControl"] {
        display: none;
    }

    /* Top navigation bar */
    .intra-topbar {
        background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
        color: #F8FAFC;
        padding: 1rem 1.25rem;
        border-radius: 12px;
        margin-bottom: 1rem;
        border: 1px solid #334155;
        box-shadow: 0 4px 12px rgba(15, 23, 42, 0.08);
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.75rem;
    }

    .intra-brand-wrap {
        display: flex;
        align-items: center;
        gap: 0.75rem;
    }

    .intra-logo-box {
        width: 38px;
        height: 38px;
        border-radius: 9px;
        background: #1D4ED8;
        display: flex;
        align-items: center;
        justify-content: center;
        font-weight: 800;
        font-size: 1rem;
        letter-spacing: 0.02em;
        color: #FFFFFF;
        flex-shrink: 0;
        box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.2);
    }

    .intra-brand {
        font-size: 1.18rem;
        font-weight: 700;
        letter-spacing: -0.015em;
        color: #FFFFFF;
        line-height: 1.2;
    }

    .intra-subtitle {
        font-size: 0.78rem;
        color: #94A3B8;
        margin-top: 0.1rem;
    }

    .intra-status-row {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.45rem;
    }

    .intra-dot-online {
        display: inline-block;
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background-color: #10B981;
        margin-right: 4px;
    }

    /* Pills and status badges */
    .intra-pill {
        display: inline-flex;
        align-items: center;
        padding: 0.22rem 0.62rem;
        border-radius: 999px;
        font-size: 0.7rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        background: #1E293B;
        color: #E2E8F0;
        border: 1px solid #334155;
        white-space: nowrap;
    }

    .intra-pill-light {
        background: var(--bg-subtle);
        color: var(--text-secondary);
        border: 1px solid var(--border-subtle);
    }

    .intra-pill-green {
        background: var(--success-bg);
        color: var(--success-fg);
        border: 1px solid var(--success-border);
    }

    .intra-pill-blue {
        background: var(--info-bg);
        color: var(--info-fg);
        border: 1px solid var(--info-border);
    }

    .intra-pill-amber {
        background: var(--warn-bg);
        color: var(--warn-fg);
        border: 1px solid var(--warn-border);
    }

    /* Avatar monograms */
    .intra-avatar {
        width: 36px;
        height: 36px;
        border-radius: 50%;
        background: #E2E8F0;
        color: #0F172A;
        font-weight: 700;
        font-size: 0.8rem;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
        border: 1px solid #CBD5E1;
    }

    .intra-avatar-accent {
        background: #DBEAFE;
        color: #1E40AF;
        border-color: #BFDBFE;
    }

    /* Unified native bordered post cards */
    div[data-testid="stVerticalBlockBorderWrapper"] {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle) !important;
        border-radius: 12px !important;
        padding: 0.35rem 0.45rem !important;
        margin-bottom: 0.5rem !important;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
        transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }

    div[data-testid="stVerticalBlockBorderWrapper"]:hover {
        border-color: var(--border-strong) !important;
        box-shadow: 0 3px 10px rgba(15, 23, 42, 0.06);
    }

    .intra-divider {
        border: 0;
        border-top: 1px solid var(--border-subtle);
        margin: 0.75rem 0 0.55rem 0;
    }

    /* Compact pill action buttons inside bordered post cards */
    div[data-testid="stVerticalBlockBorderWrapper"] div[data-testid="stHorizontalBlock"] .stButton > button,
    div[data-testid="stVerticalBlockBorderWrapper"] div[data-testid="stLayoutWrapper"] .stButton > button {
        min-height: 36px;
        height: 36px;
        padding: 0.25rem 0.9rem;
        border-radius: 999px;
        font-size: 0.83rem;
        font-weight: 600;
    }

    /* Cards */
    .intra-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 1.05rem 1.2rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
        transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }

    .intra-card:hover {
        border-color: var(--border-strong);
        box-shadow: 0 3px 8px rgba(15, 23, 42, 0.05);
    }

    .intra-card-pinned {
        border-left: 4px solid var(--brand-accent);
    }

    .intra-card-header {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.6rem;
        margin-bottom: 0.6rem;
    }

    .intra-author-block {
        display: flex;
        align-items: center;
        gap: 0.65rem;
    }

    .intra-author-name {
        font-size: 0.92rem;
        font-weight: 600;
        color: var(--text-primary);
        line-height: 1.2;
    }

    .intra-meta {
        font-size: 0.77rem;
        color: var(--text-muted);
    }

    .intra-post-title {
        font-size: 1.06rem;
        font-weight: 700;
        color: var(--text-primary);
        margin: 0.2rem 0 0.45rem 0;
        letter-spacing: -0.01em;
    }

    .intra-post-body {
        font-size: 0.93rem;
        line-height: 1.58;
        color: var(--text-secondary);
        white-space: pre-wrap;
        word-break: break-word;
    }

    /* KPI / Metric summary strip */
    .intra-kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 0.75rem;
        margin-bottom: 1rem;
    }

    .intra-kpi-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 0.85rem 1rem;
    }

    .intra-kpi-label {
        font-size: 0.72rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: var(--text-muted);
    }

    .intra-kpi-value {
        font-size: 1.25rem;
        font-weight: 700;
        color: var(--text-primary);
        margin-top: 0.2rem;
        word-break: break-word;
    }

    /* Comment items */
    .intra-comment {
        padding: 0.55rem 0.85rem;
        margin: 0.35rem 0;
        background: var(--bg-subtle);
        border-left: 3px solid var(--border-strong);
        border-radius: 6px;
    }

    /* Direct Message Bubbles */
    .dm-thread-box {
        background: var(--bg-subtle);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 1rem;
        margin: 0.75rem 0 1rem 0;
    }

    .dm-row-self {
        background: var(--info-bg);
        border: 1px solid var(--info-border);
        border-radius: 12px 12px 2px 12px;
        padding: 0.75rem 1rem;
        margin-bottom: 0.65rem;
        margin-left: 16%;
    }

    .dm-row-peer {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 12px 12px 12px 2px;
        padding: 0.75rem 1rem;
        margin-bottom: 0.65rem;
        margin-right: 16%;
    }

    .dm-wire-box {
        margin-top: 0.45rem;
        padding: 0.4rem 0.55rem;
        background: rgba(15, 23, 42, 0.04);
        border-radius: 6px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.71rem;
        color: #475569;
        word-break: break-all;
    }

    /* Auth Hero / Feature Strip */
    .auth-feature-grid {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 0.65rem;
        margin: 0.75rem 0 1rem 0;
    }

    .auth-feature-item {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 0.7rem 0.85rem;
    }

    .auth-feature-title {
        font-size: 0.8rem;
        font-weight: 700;
        color: var(--text-primary);
    }

    .auth-feature-desc {
        font-size: 0.74rem;
        color: var(--text-muted);
        margin-top: 0.15rem;
        line-height: 1.35;
    }

    /* Streamlit native widget refinements */
    div[data-testid="stTabs"] button[role="tab"] {
        font-weight: 600;
        font-size: 0.9rem;
        padding: 0.55rem 0.9rem;
    }

    div[data-testid="stForm"] {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 1rem 1.1rem;
    }

    .stButton > button,
    div[data-testid="stFormSubmitButton"] > button {
        min-height: 44px;
        border-radius: 8px;
        font-weight: 600;
        font-size: 0.88rem;
        transition: all 0.15s ease;
    }

    .stTextInput input,
    .stTextArea textarea,
    .stSelectbox div[data-baseweb="select"] > div {
        border-radius: 8px;
        border-color: var(--border-strong);
    }

    /* Responsive Mobile Breakpoints */
    @media (max-width: 720px) {
        .block-container {
            padding-left: 0.65rem;
            padding-right: 0.65rem;
            padding-top: 0.75rem;
        }
        .intra-topbar {
            padding: 0.85rem 1rem;
        }
        .intra-kpi-grid {
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .auth-feature-grid {
            grid-template-columns: 1fr;
        }
        .dm-row-self {
            margin-left: 4%;
        }
        .dm-row-peer {
            margin-right: 4%;
        }
    }
</style>
"""
