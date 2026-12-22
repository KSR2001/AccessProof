/* AccessProof local dashboard interactions (Chart.js + HTMX + responsive nav). */
(function () {
  "use strict";

  var outcomeChart = null;

  function renderOutcomeChart() {
    var canvas = document.getElementById("audit-outcome-chart");
    var dataEl = document.getElementById("audit-chart-data");
    if (!canvas || !dataEl || typeof window.Chart !== "function") {
      return;
    }

    var payload;
    try {
      payload = JSON.parse(dataEl.textContent || "{}");
    } catch (_err) {
      return;
    }

    if (outcomeChart) {
      outcomeChart.destroy();
      outcomeChart = null;
    }

    outcomeChart = new window.Chart(canvas, {
      type: "doughnut",
      data: {
        labels: payload.labels || [],
        datasets: [
          {
            data: payload.values || [],
            backgroundColor: [
              "#22c55e",
              "#38bdf8",
              "#6366f1",
              "#ef4444",
              "#f97316",
              "#f59e0b",
            ],
            borderColor: "#111827",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              color: "#e5edf7",
              boxWidth: 12,
              padding: 12,
            },
          },
        },
      },
    });
  }

  function wireResponsiveMenu() {
    var toggle = document.getElementById("menu-toggle");
    var sidebar = document.getElementById("sidebar");
    if (!toggle || !sidebar) {
      return;
    }
    toggle.addEventListener("click", function () {
      var isOpen = sidebar.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    wireResponsiveMenu();
    renderOutcomeChart();
  });

  // Allow HTMX to render sanitized HTTP 404/503 error panels cleanly without breaking the page.
  document.addEventListener("htmx:beforeSwap", function (event) {
    if (
      event.detail &&
      event.detail.xhr &&
      (event.detail.xhr.status === 404 || event.detail.xhr.status === 503)
    ) {
      event.detail.shouldSwap = true;
      event.detail.isError = false;
    }
  });

  document.addEventListener("htmx:afterSwap", function () {
    renderOutcomeChart();
  });
})();
