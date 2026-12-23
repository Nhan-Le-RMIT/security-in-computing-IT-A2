// Vaultline front-end helpers. Vanilla JS, no dependencies.
(function () {
  "use strict";

  // Confirm dialogs for destructive / state-changing buttons: <button data-confirm="...">
  document.addEventListener("click", function (e) {
    var el = e.target.closest("[data-confirm]");
    if (el && !window.confirm(el.getAttribute("data-confirm"))) {
      e.preventDefault();
    }
  });

  // Client-side table filter: <input data-filter-table="#tableId">
  document.querySelectorAll("[data-filter-table]").forEach(function (input) {
    var table = document.querySelector(input.getAttribute("data-filter-table"));
    if (!table) return;
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      table.querySelectorAll("tbody tr").forEach(function (row) {
        row.hidden = q && row.textContent.toLowerCase().indexOf(q) === -1;
      });
    });
  });

  // Live amount preview on the transfer form (display only; server is authoritative).
  var amount = document.querySelector("[data-amount-preview-source]");
  var target = document.querySelector("[data-amount-preview]");
  if (amount && target) {
    var sym = target.getAttribute("data-symbol") || "";
    var render = function () {
      var v = parseFloat(amount.value);
      target.textContent = isNaN(v) ? "-" : sym + v.toFixed(2);
    };
    amount.addEventListener("input", render);
    render();
  }

  // Memo character counter: <textarea data-counter="#id" maxlength="...">
  document.querySelectorAll("textarea[data-counter]").forEach(function (ta) {
    var out = document.querySelector(ta.getAttribute("data-counter"));
    if (!out) return;
    var max = ta.getAttribute("maxlength");
    var update = function () {
      out.textContent = ta.value.length + (max ? " / " + max : "");
    };
    ta.addEventListener("input", update);
    update();
  });
})();

const input = document.querySelector("[data-amount-preview-source]");
const preview = document.querySelector("[data-amount-preview]");

if (input && preview) {
  const symbol = preview.dataset.symbol || "₫";

  const updatePreview = () => {
    const value = Number(input.value);
    if (!input.value || Number.isNaN(value)) {
      preview.textContent = "-";
      return;
    }
    preview.textContent = `${value.toLocaleString("en-US")}${symbol}`;
  };

  input.addEventListener("input", updatePreview);
  updatePreview(); // run once on load in case form.amount is pre-filled
}
