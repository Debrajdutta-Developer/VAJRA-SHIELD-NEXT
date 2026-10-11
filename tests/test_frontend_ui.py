"""Unit and Contract Tests for Frontend UI Components, Accessibility, and Security."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


class TestFrontendUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root_dir = Path(__file__).resolve().parent.parent
        cls.html_path = cls.root_dir / "vajra_shield" / "web" / "index.html"
        cls.css_path = cls.root_dir / "vajra_shield" / "web" / "static" / "css" / "dashboard.css"
        cls.js_path = cls.root_dir / "vajra_shield" / "web" / "static" / "js" / "app.js"

        cls.html = cls.html_path.read_text(encoding="utf-8")
        cls.css = cls.css_path.read_text(encoding="utf-8")
        cls.js = cls.js_path.read_text(encoding="utf-8")

    def test_html_wcag_accessibility_standards(self):
        # 1. lang attribute on html tag
        self.assertRegex(self.html, r'<html\s+lang=["\']en["\']')
        # 2. Viewport meta tag
        self.assertIn('name="viewport"', self.html)
        # 3. Skip link for keyboard users
        self.assertIn('class="skip-link"', self.html)
        # 4. Semantic landmarks
        self.assertIn("<header", self.html)
        self.assertIn("<main", self.html)
        self.assertIn("<footer", self.html)
        # 5. ARIA live regions for telemetry & alerts
        self.assertIn('aria-live="polite"', self.html)
        # 6. Form controls have labels
        self.assertIn('<label for="ingest-format-select"', self.html)
        self.assertIn('<label for="login-username"', self.html)

    def test_css_design_system_and_responsiveness(self):
        # Contrast variables
        self.assertIn("--bg-primary", self.css)
        self.assertIn("--text-primary", self.css)
        self.assertIn("--focus-ring", self.css)
        # Focus-visible pseudo-class
        self.assertIn(":focus-visible", self.css)
        # Responsive breakpoints
        self.assertRegex(self.css, r"@media\s*\(\s*max-width:\s*\d+px\s*\)")

    def test_javascript_xss_prevention(self):
        # Check that escapeHtml function is implemented and escapes HTML special characters
        self.assertIn("function escapeHtml", self.js)
        self.assertIn("&amp;", self.js)
        self.assertIn("&lt;", self.js)
        self.assertIn("&gt;", self.js)
        self.assertIn("&quot;", self.js)

    def test_javascript_token_storage_and_headers(self):
        # Session storage used for bearer token
        self.assertIn("sessionStorage.getItem('vajra_token')", self.js)
        self.assertIn("Authorization", self.js)
        self.assertIn("Bearer", self.js)


if __name__ == "__main__":
    unittest.main()
