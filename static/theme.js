/**
 * Global Light / Dark Mode Theme Manager for Cloud ZTA
 * Persists preference in localStorage and broadcasts 'themechange' for Chart.js updates.
 */
(function () {
    const STORAGE_KEY = "cloudzta-theme";

    function getStoredTheme() {
        try {
            const saved = localStorage.getItem(STORAGE_KEY);
            if (saved === "light" || saved === "dark") return saved;
        } catch (e) {
            // Ignore storage errors (private mode, etc.)
        }
        return "dark";
    }

    function updateToggleButtons(theme) {
        const isLight = theme === "light";
        document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
            const icon = btn.querySelector("i");
            const label = btn.querySelector(".theme-toggle-label");
            if (icon) {
                icon.className = isLight ? "fa-solid fa-moon" : "fa-solid fa-sun";
            }
            if (label) {
                label.textContent = isLight ? "Dark" : "Light";
            }
            btn.setAttribute("title", isLight ? "Switch to Dark Mode" : "Switch to Light Mode");
            btn.setAttribute("aria-label", isLight ? "Switch to Dark Mode" : "Switch to Light Mode");
        });
    }

    function applyTheme(theme, persist) {
        const normalized = theme === "light" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", normalized);
        if (persist !== false) {
            try {
                localStorage.setItem(STORAGE_KEY, normalized);
            } catch (e) {
                // Ignore storage errors
            }
        }
        updateToggleButtons(normalized);
        window.dispatchEvent(new CustomEvent("themechange", { detail: { theme: normalized } }));
    }

    window.getCloudZtaTheme = function () {
        return document.documentElement.getAttribute("data-theme") || getStoredTheme();
    };

    window.applyCloudZtaTheme = applyTheme;

    window.toggleTheme = function () {
        const current = window.getCloudZtaTheme();
        applyTheme(current === "light" ? "dark" : "light", true);
    };

    // Apply immediately to avoid flash of wrong theme
    applyTheme(getStoredTheme(), false);

    // Re-sync button icons once DOM finishes parsing
    document.addEventListener("DOMContentLoaded", function () {
        updateToggleButtons(window.getCloudZtaTheme());
    });
})();
