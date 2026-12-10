/**
 * SecureCode AI - UI interactions
 * - Mobile sidebar toggle
 * - Dashboard severity chart (Chart.js)
 * - Upload dropzone file name + scan progress state
 */
(function () {
  "use strict";

  // -------------------------
  // Mobile sidebar
  // -------------------------
  const sidebar = document.getElementById("sidebar");
  const overlay = document.getElementById("sidebarOverlay");
  const menuBtn = document.getElementById("mobileMenuBtn");

  function openSidebar() {
    if (!sidebar) return;
    sidebar.classList.add("open");
    if (overlay) overlay.classList.add("show");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "true");
  }

  function closeSidebar() {
    if (!sidebar) return;
    sidebar.classList.remove("open");
    if (overlay) overlay.classList.remove("show");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
  }

  if (menuBtn) {
    menuBtn.addEventListener("click", function () {
      if (sidebar && sidebar.classList.contains("open")) closeSidebar();
      else openSidebar();
    });
  }
  if (overlay) overlay.addEventListener("click", closeSidebar);
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeSidebar();
  });

  // -------------------------
  // Dashboard chart
  // -------------------------
  const chartCanvas = document.getElementById("severityChart");
  if (chartCanvas && window.Chart && window.SCA_CHART_DATA) {
    const data = window.SCA_CHART_DATA;
    const values = Array.isArray(data.values) ? data.values : [0, 0, 0, 0, 0];
    const total = values.reduce((a, b) => a + Number(b || 0), 0);

    // If no data, show a subtle empty chart state.
    const chartValues = total === 0 ? [1] : values;
    const chartLabels = total === 0 ? ["No findings yet"] : (data.labels || ["Critical", "High", "Medium", "Low", "Informational"]);
    const chartColors = total === 0
      ? ["#29405f"]
      : ["#dc3545", "#fd7e14", "#f0c04a", "#3dd6d0", "#7f8ea3"];

    const ctx = chartCanvas.getContext("2d");
    // eslint-disable-next-line no-new
    new Chart(ctx, {
      type: "doughnut",
      data: {
        labels: chartLabels,
        datasets: [{
          data: chartValues,
          backgroundColor: chartColors,
          borderColor: "#111b2e",
          borderWidth: 3,
          hoverOffset: 6,
          spacing: 2,
          borderRadius: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "68%",
        animation: { duration: 500 },
        plugins: {
          legend: { display: false },
          tooltip: {
            enabled: total !== 0,
            backgroundColor: "#15233a",
            borderColor: "#2a3d5c",
            borderWidth: 1,
            titleColor: "#eef5fc",
            bodyColor: "#d5e2f1",
            padding: 10,
            displayColors: true
          }
        }
      },
      plugins: total === 0 ? [{
        id: "emptyLabel",
        afterDraw(chart) {
          const { ctx: c, chartArea } = chart;
          if (!chartArea) return;
          const x = (chartArea.left + chartArea.right) / 2;
          const y = (chartArea.top + chartArea.bottom) / 2;
          c.save();
          c.fillStyle = "#8fa3ba";
          c.font = "600 13px Inter, Arial, sans-serif";
          c.textAlign = "center";
          c.textBaseline = "middle";
          c.fillText("No scan data yet", x, y);
          c.restore();
        }
      }] : []
    });
  }

  // -------------------------
  // Upload page UX
  // -------------------------
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("source_file");
  const selectedFile = document.getElementById("selectedFile");
  const uploadForm = document.getElementById("uploadForm");
  const scanBtn = document.getElementById("scanBtn");
  const scanProgress = document.getElementById("scanProgress");

  function setSelectedFile(file) {
    if (!selectedFile) return;
    if (!file) {
      selectedFile.textContent = "";
      return;
    }
    const sizeKB = Math.max(1, Math.round(file.size / 1024));
    selectedFile.textContent = "Selected: " + file.name + " (" + sizeKB + " KB)";
  }

  if (fileInput) {
    fileInput.addEventListener("change", function () {
      const file = fileInput.files && fileInput.files[0];
      setSelectedFile(file || null);
    });
  }

  if (dropzone && fileInput) {
    ["dragenter", "dragover"].forEach(function (evt) {
      dropzone.addEventListener(evt, function (e) {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach(function (evt) {
      dropzone.addEventListener(evt, function (e) {
        e.preventDefault();
        dropzone.classList.remove("dragover");
      });
    });
    dropzone.addEventListener("drop", function (e) {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (!files || !files.length) return;
      // Assign dropped file to input (supported in modern browsers)
      const dt = new DataTransfer();
      dt.items.add(files[0]);
      fileInput.files = dt.files;
      setSelectedFile(files[0]);
    });
  }

  if (uploadForm) {
    uploadForm.addEventListener("submit", function (e) {
      if (!fileInput || !fileInput.files || !fileInput.files.length) return;
      const file = fileInput.files[0];
      const name = (file.name || "").toLowerCase();
      const allowed = [".py", ".js", ".php", ".java"];
      const ok = allowed.some(function (ext) { return name.endsWith(ext); });
      if (!ok) {
        e.preventDefault();
        alert("Please select a supported source file (.py, .js, .php, .java).");
        return;
      }
      if (file.size > 1024 * 1024) {
        e.preventDefault();
        alert("File is too large. Maximum allowed size is 1 MB.");
        return;
      }
      if (scanProgress) scanProgress.classList.remove("d-none");
      if (scanBtn) {
        scanBtn.disabled = true;
        scanBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>Scanning...';
      }
    });
  }
})();
