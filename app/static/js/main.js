const threatSearchForm = document.querySelector("#threat-search-form");

if (threatSearchForm) {
  threatSearchForm.addEventListener("submit", () => {
    const button = document.querySelector("#threat-search-button");
    const loading = document.querySelector("#threat-search-loading");

    if (button && loading) {
      button.disabled = true;
      button.textContent = "Searching…";
      loading.hidden = false;
    }
  });
}
