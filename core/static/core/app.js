document.addEventListener("DOMContentLoaded", () => {
  // Preenchimento automático a partir do catálogo de achados
  const catalogDataEl = document.getElementById("catalog-data");
  const catalogSelect = document.getElementById("catalog-select");
  const catalogApplyBtn = document.getElementById("catalog-apply");

  if (catalogDataEl && catalogSelect && catalogApplyBtn) {
    let entries = [];
    try {
      entries = JSON.parse(catalogDataEl.textContent || "[]");
    } catch (_) {
      entries = [];
    }

    const byId = new Map(entries.map((item) => [String(item.id), item]));

    const applyEntry = () => {
      const selected = byId.get(catalogSelect.value);
      if (!selected) return;

      const fields = {
        id_title: selected.title,
        id_category: selected.category,
        id_severity: selected.severity,
        id_description: selected.description,
        id_recommendation: selected.recommendation,
        id_owasp: selected.owasp,
        id_cwe: selected.cwe,
        id_cve: selected.cve,
      };

      Object.entries(fields).forEach(([id, value]) => {
        const input = document.getElementById(id);
        if (input && value !== undefined && value !== null) {
          input.value = value;
        }
      });
    };

    catalogApplyBtn.addEventListener("click", applyEntry);
    catalogSelect.addEventListener("change", () => {
      if (catalogSelect.value) {
        applyEntry();
      }
    });
  }

  // Botão de impressão no relatório HTML
  const printBtn = document.getElementById("print-report-btn");
  if (printBtn) {
    printBtn.addEventListener("click", () => window.print());
  }
});
