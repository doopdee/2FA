// The button stays hidden if the browser cannot copy (no JavaScript or no HTTPS).
const button = document.getElementById("copy-codes");

if (navigator.clipboard) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const codes = [...document.querySelectorAll("#codes li")].map((li) => li.textContent.trim());
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      button.textContent = "Codes copied";
    } catch {
      button.textContent = "Copy failed. Write them down";
    }
  });
}
