const byId = (id) => document.getElementById(id);
const experiments = byId("experiment");
const metrics = byId("metric");
const algorithms = byId("algorithm");
const number = new Intl.NumberFormat("en", {maximumFractionDigits: 3});
const text = (node, content) => { node.textContent = content; };
let data;

function options(control, values) {
  control.replaceChildren(...values.map(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    text(option, label);
    return option;
  }));
  control.disabled = !values.length;
}

function render() {
  const dataset = data[experiments.value];
  const metric = dataset.metrics[metrics.value];
  const rows = metric ? metric.rows.filter(row => algorithms.value === "all" || row.name === algorithms.value) : [];
  text(byId("measure-title"), metric ? metric.title : dataset.title);
  text(byId("context"), dataset.context);
  byId("measurements").hidden = rows.length === 0;
  text(byId("caption"), metric ? `Measured values · ${metric.unit}` : "Measured values");
  const body = byId("rows");
  const chart = byId("chart");
  const nav = byId("references");
  body.replaceChildren();
  chart.replaceChildren();
  nav.replaceChildren();
  const extent = Math.max(1e-12, ...rows.map(row => Math.abs(row.value)));
  const signed = rows.some(row => row.value < 0);
  for (const row of rows) {
    const tr = body.insertRow();
    const label = document.createElement("th");
    label.scope = "row";
    text(label, row.name);
    tr.append(label);
    text(tr.insertCell(), number.format(row.value));
    text(tr.insertCell(), row.lower == null ? "Unavailable" : `${number.format(row.lower)} to ${number.format(row.upper)}`);
    text(tr.insertCell(), row.units);
    const item = document.createElement("div");
    item.className = "bar-row";
    const name = document.createElement("span");
    text(name, row.name);
    const track = document.createElement("div");
    track.className = "track";
    const bar = document.createElement("div");
    bar.className = row.family === "classical" ? "bar" : "bar pq";
    bar.style.width = `${(signed ? 50 : 100) * Math.abs(row.value) / extent}%`;
    if (signed) {
      track.classList.add("signed");
      bar.style.left = row.value < 0 ? `${50 - 50 * Math.abs(row.value) / extent}%` : "50%";
    }
    track.append(bar);
    const value = document.createElement("span");
    text(value, number.format(row.value));
    item.append(name, track, value);
    chart.append(item);
  }
  for (const link of dataset.links) {
    const a = document.createElement("a");
    a.href = link.url;
    text(a, link.label);
    nav.append(a);
  }
}

function selectMetric() {
  const metric = data[experiments.value].metrics[metrics.value];
  const names = [...new Set((metric?.rows ?? []).map(row => row.name))];
  const profile = experiments.value === "network";
  text(byId("filter-label"), profile ? "Network profile" : "Algorithm or comparison");
  options(algorithms, names.length ? [["all", profile ? "All profiles" : "All results"],
    ...names.map(name => [name, name])] : []);
  render();
}

function selectExperiment() {
  options(metrics, Object.entries(data[experiments.value].metrics).map(([k, metric]) => [k, metric.title]));
  selectMetric();
}

experiments.addEventListener("change", selectExperiment);
metrics.addEventListener("change", selectMetric);
algorithms.addEventListener("change", render);

try {
  const response = await fetch("./measurements.json");
  if (!response.ok) throw new Error("Source unavailable");
  data = await response.json();
  options(experiments, Object.entries(data).map(([k, value]) => [k, value.title]));
  selectExperiment();
} catch {
  text(byId("context"), "Experiment data could not be loaded. Consult the repository for audited datasets.");
}
