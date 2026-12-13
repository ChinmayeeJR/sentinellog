"""
dashboard/theme.py — SOC dark theme: palette, CSS and Plotly styling.

Colour roles (validated with the dataviz palette validator on the #111c33 card surface):
  * Risk severity uses the fixed STATUS palette and is always paired with an
    icon + text label (never colour alone).
  * Categorical series use at most 3 slots, in fixed order: blue, orange, aqua
    (all-pairs CVD ΔE ≥ 12.8, normal-vision ΔE ≥ 19.4 on the dark surface).
  * Magnitude uses a single-hue blue sequential ramp (dark → light on dark).
"""
from __future__ import annotations

import plotly.graph_objects as go

BG = "#0a1222"
SURFACE = "#111c33"
SURFACE_2 = "#16233f"
BORDER = "rgba(148,180,230,0.14)"
INK = "#e6edf7"
INK_2 = "#93a4c3"
ACCENT = "#22d3ee"
GRID = "rgba(255,255,255,0.07)"
AXIS = "rgba(255,255,255,0.22)"

SERIES = ["#338ced", "#e76624", "#00a888"]          # categorical slots 1-3, fixed order
SEQ_BLUE = ["#13203b", "#0f4a96", "#2370cd", "#519ced", "#9dc8f7"]

RISK_COLORS = {"CRITICAL": "#dc3c3d", "HIGH": "#f18a59", "MEDIUM": "#fbb315", "LOW": "#0aac23"}
RISK_ICONS = {"CRITICAL": "⬢", "HIGH": "▲", "MEDIUM": "◆", "LOW": "●"}
RISK_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
CONF_COLORS = {"HIGH": "#22d3ee", "MEDIUM": "#93a4c3", "LOW": "#5d6b86"}

CSS = f"""
<style>
:root {{ --accent:{ACCENT}; }}
html, body, [class*="css"] {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }}
.stApp {{ background: radial-gradient(1200px 600px at 10% -10%, #10234a 0%, {BG} 55%) fixed; }}
[data-testid="stSidebar"] {{ background: #081020; border-right: 1px solid {BORDER}; }}
[data-testid="stHeader"] {{ background: transparent; }}
.block-container {{ padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1500px; }}
h1, h2, h3 {{ letter-spacing: -0.01em; }}
.sl-title {{ font-size: 1.65rem; font-weight: 700; color: {INK}; margin: 0; }}
.sl-sub {{ color: {INK_2}; font-size: 0.92rem; margin-top: 2px; }}
.sl-eyebrow {{ color: {ACCENT}; font-size: 0.72rem; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; }}
.sl-card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px; padding: 16px 18px; height: 100%; }}
.sl-kpi-label {{ color: {INK_2}; font-size: 0.75rem; text-transform: uppercase; letter-spacing: .08em; }}
.sl-kpi-value {{ color: {INK}; font-size: 1.9rem; font-weight: 700; line-height: 1.15; margin-top: 4px; }}
.sl-kpi-note {{ color: {INK_2}; font-size: 0.78rem; margin-top: 2px; }}
.sl-kpi-bar {{ height: 3px; border-radius: 3px; margin-top: 10px; background: linear-gradient(90deg, var(--kc) 0%, transparent 100%); }}
.sl-badge {{ display:inline-block; padding: 2px 10px; border-radius: 999px; font-size: .74rem; font-weight: 700;
            letter-spacing: .04em; border: 1px solid var(--bc); color: {INK}; background: color-mix(in srgb, var(--bc) 22%, transparent); }}
.sl-section {{ color: {INK}; font-weight: 650; font-size: 1.02rem; margin: 18px 0 6px 0; display:flex; gap:8px; align-items:center; }}
.sl-section:before {{ content:""; width:4px; height:16px; background:{ACCENT}; border-radius:2px; display:inline-block; }}
.sl-banner {{ background: rgba(34,211,238,0.07); border: 1px solid rgba(34,211,238,0.30); color: {INK_2};
             border-radius: 10px; padding: 8px 14px; font-size: .8rem; margin-bottom: 10px; }}
.sl-evidence {{ background: {SURFACE_2}; border-left: 3px solid var(--bc); border-radius: 8px; padding: 10px 14px; margin-bottom: 8px; }}
.sl-evidence b {{ color: {INK}; }}
.sl-evidence .cond {{ font-family: ui-monospace, Consolas, monospace; font-size: .74rem; color: {INK_2}; }}
.sl-narrative {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px; padding: 16px 20px; color: {INK};
                line-height: 1.6; white-space: pre-wrap; font-size: .92rem; }}
.sl-status-dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; }}
.sl-mono {{ font-family: ui-monospace, Consolas, monospace; font-size: .8rem; color: {INK_2}; }}
div[data-testid="stMetric"] {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px; padding: 12px 16px; }}
div[data-testid="stDataFrame"] {{ border: 1px solid {BORDER}; border-radius: 10px; }}
.stTabs [data-baseweb="tab-list"] {{ gap: 4px; }}
.stTabs [data-baseweb="tab"] {{ background: {SURFACE}; border-radius: 8px 8px 0 0; padding: 6px 14px; }}
</style>
"""


def style_fig(fig: go.Figure, height: int = 320, legend: bool = True, title: str | None = None) -> go.Figure:
    """Apply the SOC chart chrome: recessive grid, thin axes, system ink, hover on."""
    fig.update_layout(
        template="plotly_dark", height=height, paper_bgcolor=SURFACE, plot_bgcolor=SURFACE,
        font=dict(family='system-ui, -apple-system, "Segoe UI", sans-serif', color=INK, size=12),
        margin=dict(l=12, r=12, t=46 if title else 16, b=10),
        title=dict(text=title, font=dict(size=14, color=INK), x=0.01, y=0.97) if title else None,
        hoverlabel=dict(bgcolor="#0b1529", bordercolor=ACCENT, font=dict(color=INK, size=12)),
        legend=dict(orientation="h", yanchor="bottom", y=1.0, xanchor="right", x=1, font=dict(color=INK_2),
                    bgcolor="rgba(0,0,0,0)") if legend else None,
        showlegend=legend, bargap=0.25,
    )
    fig.update_xaxes(gridcolor=GRID, linecolor=AXIS, zeroline=False, tickfont=dict(color=INK_2),
                     title_font=dict(color=INK_2))
    fig.update_yaxes(gridcolor=GRID, linecolor=AXIS, zeroline=False, tickfont=dict(color=INK_2),
                     title_font=dict(color=INK_2))
    return fig


def badge(category: str) -> str:
    c = RISK_COLORS.get(category, INK_2)
    return f'<span class="sl-badge" style="--bc:{c}">{RISK_ICONS.get(category, "")} {category}</span>'


def risk_label(category: str) -> str:
    return f"{RISK_ICONS.get(category, '')} {category}"
