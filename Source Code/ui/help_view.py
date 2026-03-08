"""
SAS DeviceNet Diagnostics Tool — Help View
Detailed descriptions and step-by-step instructions for every tool.
"""

import logging
import customtkinter as ctk
from ui.theme import *
from ui.widgets import enable_touch_scroll

logger = logging.getLogger(__name__)


HELP_SECTIONS = [
    {
        "icon": "🔗",
        "title": "DeviceNet Scan",
        "description": (
            "The DeviceNet Scan tool reads the device table from a DeviceNet scanner "
            "module (1756-DNB, 1769-SDN, etc.) by routing CIP messages through "
            "a PLC's backplane or directly via a 1784-U2DN USB adapter. It queries "
            "all 64 MAC IDs and reads the scanner's CIP attributes to retrieve the "
            "full DeviceNet device table including vendor, product type, status, and "
            "fault information.\n\n"
            "This gives you a quick snapshot of the entire DeviceNet network without "
            "needing RSNetWorx or other specialized tools."
        ),
        "steps": [
            "Select the connection method: Backplane (via PLC) or U2DN (direct USB).",
            "For Backplane mode: Enter the IP address of the ControlLogix or "
            "CompactLogix PLC that contains the DeviceNet scanner module.",
            "Enter the slot number where the DeviceNet scanner module (1756-DNB, "
            "1769-SDN) is installed.",
            "Click 'Scan DeviceNet' to read the scanner's device table.",
            "Results appear in the 8x8 MAC ID grid — green = online, red = faulted, "
            "dark = empty. Click any node to see full identity details.",
            "Use 'Export CSV' to save the DeviceNet device table for documentation.",
        ],
    },
    {
        "icon": "📈",
        "title": "DeviceNet Network Monitor",
        "description": (
            "The DeviceNet Network Monitor continuously polls the entire DeviceNet "
            "network through a PLC backplane scanner. It tracks every node's "
            "online/offline status, response times, and the scanner's bus-off "
            "counter over time. This is designed for catching intermittent "
            "DeviceNet problems that are hard to reproduce.\n\n"
            "Run it for minutes or hours — the longer it runs, the more patterns "
            "it can detect. When you click Analyze, it examines all collected data "
            "and produces a plain-language report identifying root causes.\n\n"
            "The analyzer detects 11 DeviceNet-specific patterns including bus-off "
            "root cause correlation, periodic failure patterns, correlated node "
            "dropouts, and per-node reliability rankings."
        ),
        "steps": [
            "Enter the PLC IP address and slot number of the DeviceNet scanner.",
            "Click 'Discover Nodes' to find all online nodes on the DeviceNet bus.",
            "Review the discovered nodes — each shows MAC ID and product name.",
            "Set the poll interval (default 3 seconds).",
            "Click 'Start Monitor' to begin continuous polling.",
            "Let it run while the problem is occurring. The event log shows "
            "transitions in real-time (node offline, bus-off events, etc.).",
            "Click 'Analyze' to generate a diagnostic report with root cause "
            "identification.",
            "Use 'Export CSV' to save the raw monitoring data for further analysis.",
        ],
    },
    {
        "icon": "⚙",
        "title": "Settings",
        "description": (
            "Configure application preferences including theme (light/dark mode), "
            "network adapter filtering, and default connection parameters."
        ),
        "steps": [
            "Click 'Settings' in the sidebar.",
            "Change the theme between Light and Dark mode.",
            "Configure default PLC IP and scanner slot for faster setup.",
            "Click 'Save' to apply changes.",
        ],
    },
]

QUICK_REF = [
    ("I need a quick snapshot of every node on a DeviceNet bus",
     "🔗  DeviceNet Scan"),
    ("DeviceNet bus-off faults keep happening and I can't find the cause",
     "📈  DeviceNet Network Monitor"),
    ("Nodes drop offline intermittently",
     "📈  DeviceNet Network Monitor — run for extended period"),
    ("I need to identify which device is causing bus-off events",
     "📈  DeviceNet Network Monitor — check bus-off correlation"),
]


class HelpView(ctk.CTkFrame):
    """Built-in documentation and usage guide."""

    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self._build_ui()

    def _build_ui(self):
        # Header
        header = ctk.CTkFrame(self, fg_color="transparent", height=60)
        header.pack(fill="x", padx=24, pady=(16, 8))
        header.pack_propagate(False)

        ctk.CTkLabel(header, text="📖  Help & Documentation",
                     font=(FONT_FAMILY, FONT_SIZE_TITLE, "bold"),
                     text_color=TEXT_PRIMARY, anchor="w").pack(
                         side="left", fill="x", expand=True)

        # Scrollable content
        self._scroll = ctk.CTkScrollableFrame(
            self, fg_color="transparent",
            scrollbar_button_color=BORDER_COLOR,
            scrollbar_button_hover_color=SAS_BLUE,
        )
        self._scroll.pack(fill="both", expand=True, padx=24, pady=(0, 16))
        enable_touch_scroll(self._scroll)

        # Tool sections
        for section in HELP_SECTIONS:
            self._build_section(section)

        # Quick reference
        self._build_quick_ref()

        # Footer
        footer = ctk.CTkFrame(self._scroll, fg_color="transparent")
        footer.pack(fill="x", pady=(24, 8))
        ctk.CTkLabel(footer,
                     text=f"{APP_COMPANY}  •  v{APP_VERSION}",
                     font=(FONT_FAMILY, FONT_SIZE_SMALL),
                     text_color=TEXT_MUTED).pack()

    def _build_section(self, section):
        card = ctk.CTkFrame(self._scroll, fg_color=BG_CARD,
                            corner_radius=CARD_CORNER_RADIUS)
        card.pack(fill="x", pady=(0, 12))

        # Title
        title_frame = ctk.CTkFrame(card, fg_color="transparent")
        title_frame.pack(fill="x", padx=CARD_PADDING, pady=(CARD_PADDING, 8))

        ctk.CTkLabel(title_frame,
                     text=f"{section['icon']}  {section['title']}",
                     font=(FONT_FAMILY, FONT_SIZE_HEADING, "bold"),
                     text_color=TEXT_PRIMARY, anchor="w").pack(
                         side="left", fill="x", expand=True)

        # Description
        ctk.CTkLabel(card, text=section["description"],
                     font=(FONT_FAMILY, FONT_SIZE_BODY),
                     text_color=TEXT_SECONDARY, anchor="w",
                     justify="left", wraplength=700).pack(
                         fill="x", padx=CARD_PADDING, pady=(0, 8))

        # Steps
        if section.get("steps"):
            steps_frame = ctk.CTkFrame(card, fg_color=BG_DARK,
                                       corner_radius=6)
            steps_frame.pack(fill="x", padx=CARD_PADDING,
                           pady=(0, CARD_PADDING))

            ctk.CTkLabel(steps_frame, text="How to use:",
                         font=(FONT_FAMILY, FONT_SIZE_SMALL, "bold"),
                         text_color=SAS_BLUE, anchor="w").pack(
                             fill="x", padx=12, pady=(8, 4))

            for i, step in enumerate(section["steps"], 1):
                ctk.CTkLabel(steps_frame,
                             text=f"  {i}.  {step}",
                             font=(FONT_FAMILY, FONT_SIZE_SMALL),
                             text_color=TEXT_SECONDARY, anchor="w",
                             justify="left", wraplength=660).pack(
                                 fill="x", padx=12, pady=(0, 2))

            # Bottom padding
            ctk.CTkFrame(steps_frame, fg_color="transparent",
                        height=8).pack(fill="x")

    def _build_quick_ref(self):
        card = ctk.CTkFrame(self._scroll, fg_color=BG_CARD,
                            corner_radius=CARD_CORNER_RADIUS)
        card.pack(fill="x", pady=(12, 0))

        ctk.CTkLabel(card, text="🎯  Quick Reference — Which Tool Do I Need?",
                     font=(FONT_FAMILY, FONT_SIZE_HEADING, "bold"),
                     text_color=TEXT_PRIMARY, anchor="w").pack(
                         fill="x", padx=CARD_PADDING, pady=(CARD_PADDING, 8))

        for situation, tool in QUICK_REF:
            row = ctk.CTkFrame(card, fg_color="transparent")
            row.pack(fill="x", padx=CARD_PADDING, pady=(0, 4))

            ctk.CTkLabel(row, text=f"•  {situation}",
                         font=(FONT_FAMILY, FONT_SIZE_SMALL),
                         text_color=TEXT_SECONDARY, anchor="w",
                         justify="left", wraplength=500).pack(
                             side="left", fill="x", expand=True)

            ctk.CTkLabel(row, text=f"→  {tool}",
                         font=(FONT_FAMILY, FONT_SIZE_SMALL, "bold"),
                         text_color=SAS_BLUE, anchor="e").pack(side="right")

        ctk.CTkFrame(card, fg_color="transparent",
                    height=CARD_PADDING).pack(fill="x")
