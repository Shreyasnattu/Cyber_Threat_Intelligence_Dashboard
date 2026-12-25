// Dashboard front-end: submit an indicator, render the JSON report.
const form = document.getElementById("analyse-form");
const input = document.getElementById("indicator");
const result = document.getElementById("result");
const errorBox = document.getElementById("error");
let lastReport = null;

document.querySelectorAll(".examples a").forEach((a) =>
  a.addEventListener("click", (e) => {
    e.preventDefault();
    input.value = a.dataset.i;
    form.requestSubmit();
  })
);

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  errorBox.hidden = true;
  result.hidden = true;
  const resp = await fetch("/api/analyse", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ indicator: input.value }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    errorBox.textContent = data.error || "Analysis failed.";
    errorBox.hidden = false;
    return;
  }
  lastReport = data;
  render(data);
});

function render(report) {
  const score = document.getElementById("score");
  score.textContent = report.risk.score;
  score.className = "score " + report.risk.verdict.toLowerCase();
  document.getElementById("verdict").textContent =
    `${report.risk.verdict} risk — ${report.indicator}`;
  document.getElementById("meta").textContent =
    `Type: ${report.indicator_type}` +
    (report.hash_algorithm ? ` (${report.hash_algorithm})` : "") +
    ` · ${new Date(report.analysed_at).toLocaleString()}` +
    (report.demo_mode ? " · includes demo data" : "");
  document.getElementById("explanation").innerHTML =
    report.risk.explanation.map((line) => `<li>${line}</li>`).join("");

  document.getElementById("sources").innerHTML = report.sources
    .map((s) => {
      const lines = [];
      if (s.total_votes) lines.push(`Malicious engines: ${s.malicious_votes}/${s.total_votes}`);
      if (s.abuse_confidence !== null) lines.push(`Abuse confidence: ${s.abuse_confidence}%`);
      if (s.pulse_count !== null) lines.push(`OTX pulses: ${s.pulse_count}`);
      if (s.error) lines.push(s.error);
      return `<div class="card"><h3>${s.source}
        ${s.demo ? '<span class="tag">DEMO</span>' : ""}</h3>
        <p>${lines.join("<br>") || "No data."}</p></div>`;
    })
    .join("");

  document.getElementById("raw").textContent = JSON.stringify(report, null, 2);
  result.hidden = false;
}

document.getElementById("download").addEventListener("click", () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)],
    { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "cti-report.json";
  a.click();
  URL.revokeObjectURL(a.href);
});
